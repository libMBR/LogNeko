"""Run on an admin machine with tencentcloud-sdk-python-teo and scoped CAM credentials."""
import argparse
import http.client
import ipaddress
import json
import socket
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from server.receiver import load_credentials
from shared.config import load_config


def load_cam(path):
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError
    secret_id, secret_key, token = (data.get(key) for key in ('secret_id', 'secret_key', 'token'))
    if any(not isinstance(value, str) or not value for value in (secret_id, secret_key)):
        raise ValueError
    if token is not None and (not isinstance(token, str) or not token):
        raise ValueError
    return secret_id, secret_key, token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--credentials', type=Path)
    parser.add_argument('--receiver-credentials', type=Path)
    parser.add_argument('--create', action='store_true', help='activate delivery after all preflight checks')
    args = parser.parse_args()
    config = load_config(args.config)
    delivery = config['cloud_delivery']
    try:
        cam = load_cam(args.credentials or Path(delivery['credentials']))
    except (OSError, ValueError):
        parser.error('cannot load CAM credentials')

    from tencentcloud.common import credential
    from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException
    from tencentcloud.teo.v20220901 import models, teo_client

    url = urlsplit(delivery['url'])
    if (url.scheme != 'https' or not url.hostname or not url.path or url.query
            or url.fragment or url.username is not None):
        parser.error('expected an HTTPS receiver URL without credentials, query, or fragment')
    port = url.port or 443
    addresses = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(url.hostname, port, type=socket.SOCK_STREAM)}
    origins = {ipaddress.ip_address(address) for address in delivery['origin_addresses']}
    if not addresses or addresses & origins:
        raise SystemExit('EdgeOne acceleration requires an L7 hostname')
    with closing(http.client.HTTPSConnection(url.hostname, port, timeout=delivery['timeout_seconds'])) as conn:
        conn.request('POST', url.path, b'{}', {'Content-Type': 'application/json'})
        with conn.getresponse() as reply:
            if reply.status != 403 or json.loads(reply.read()).get('respCode') != -1:
                raise SystemExit('Unexpected TLS endpoint or receiver authentication behavior')
    cloud = teo_client.TeoClient(credential.Credential(*cam), delivery['region'])
    selection = {key: delivery[name] for key, name in (
        ('ZoneId', 'zone'), ('Area', 'area'), ('LogType', 'log_type'), ('TaskType', 'task_type'))}
    query = models.DescribeRealtimeLogDeliveryTasksRequest()
    query.from_json_string(json.dumps({'ZoneId': selection['ZoneId'], 'Limit': 100}))
    try:
        existing = cloud.DescribeRealtimeLogDeliveryTasks(query)
    except TencentCloudSDKException:
        raise SystemExit('Cannot query EdgeOne delivery tasks') from None
    for task in existing.RealtimeLogDeliveryTasks or []:
        if all(getattr(task, key) == selection[key] for key in ('TaskType', 'LogType', 'Area')):
            print(f"Existing {selection['Area']} task:", task.TaskId, task.TaskName, '(not modified)')
            return
    if not args.create:
        print(f"Preflight OK; add --create to activate the {selection['Area']} L7 task.")
        return
    profile = config['receiver'][delivery['receiver_profile']]
    try:
        signers = load_credentials(args.receiver_credentials or Path(profile['credentials']))
        secret = signers[delivery['feed']]
    except (OSError, ValueError, KeyError):
        parser.error('cannot load receiver credentials')
    body = {**selection, 'TaskName': delivery['task_name'], 'EntityList': delivery['domains'],
            'Fields': delivery['fields'], 'LogFormat': {'FormatType': 'json'},
            'CustomEndpoint': {'Url': delivery['url'], 'Protocol': 'https',
                               'AccessId': delivery['feed'], 'AccessKey': secret, 'CompressType': 'gzip'}}
    request = models.CreateRealtimeLogDeliveryTaskRequest()
    request.from_json_string(json.dumps(body))
    try:
        created = cloud.CreateRealtimeLogDeliveryTask(request)
    except TencentCloudSDKException:
        raise SystemExit('Cannot create EdgeOne delivery task') from None
    print('Created task:', created.TaskId)


if __name__ == '__main__':
    main()
