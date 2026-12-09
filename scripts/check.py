import argparse
import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib


PYTHON_VERSION = (3, 13)


def git(*args, data=None, check=True):
    return subprocess.run(['git', *args], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=check)


def staged_files():
    selected = []
    for entry in git('ls-files', '--stage', '-z').stdout.split(b'\0'):
        if not entry:
            continue
        metadata, filename = entry.split(b'\t', 1)
        mode, oid, stage = metadata.split()
        name = os.fsdecode(filename)
        if name.partition('/')[0].casefold() == 'local':
            raise ValueError('Remove local/ files from the Git index before committing.')
        if stage != b'0':
            raise ValueError(f'{name}: unresolved merge conflict')
        if mode in (b'100644', b'100755') and (
                name.endswith(('.py', '.sh', '.toml', '.json'))
                or name in ('.githooks/pre-commit', 'deploy/logneko')):
            selected.append((name, oid))
    if not selected:
        return
    content = git('cat-file', '--batch', data=b''.join(oid + b'\n' for _, oid in selected)).stdout
    offset = 0
    for name, oid in selected:
        end = content.index(b'\n', offset)
        header = content[offset:end].split()
        if len(header) != 3 or header[:2] != [oid, b'blob']:
            raise ValueError(f'{name}: cannot read staged file')
        start = end + 1
        offset = start + int(header[2]) + 1
        yield name, content[start:offset - 1]


def validate(name, data):
    if name.endswith('.py'):
        tree = ast.parse(data, filename=name, feature_version=PYTHON_VERSION)
        compile(tree, name, 'exec', dont_inherit=True)
    elif name.endswith('.toml'):
        tomllib.loads(data.decode('utf-8'))
    elif name.endswith('.json'):
        json.loads(data.decode('utf-8'))
    else:
        shell = 'sh' if name in ('.githooks/pre-commit', 'deploy/logneko') else 'bash'
        if shutil.which(shell) is None:
            raise ValueError(f'{shell} is required for shell syntax checks')
        result = subprocess.run([shell, '-n'], input=data, capture_output=True)
        if result.returncode:
            raise ValueError(result.stderr.decode(errors='replace').strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--all-files', action='store_true')
    args = parser.parse_args()
    if sys.version_info < PYTHON_VERSION:
        parser.exit(1, 'Python 3.13 or newer is required.\n')
    try:
        root = git('rev-parse', '--show-toplevel').stdout.rstrip(b'\r\n')
        os.chdir(Path(os.fsdecode(root)))
        count = 0
        for name, data in staged_files():
            try:
                validate(name, data)
            except SyntaxError as error:
                raise ValueError(f'{name}:{error.lineno}: {error.msg}') from None
            except ValueError as error:
                raise ValueError(f'{name}: {error}') from None
            count += 1
        diff = ['-c', 'core.whitespace=blank-at-eol,space-before-tab,-blank-at-eof', 'diff', '--cached', '--check']
        if args.all_files:
            diff.append(git('hash-object', '-t', 'tree', '--stdin', data=b'').stdout.decode().strip())
        whitespace = git(*diff, check=False)
        if whitespace.returncode:
            sys.stderr.write((whitespace.stdout + whitespace.stderr).decode(errors='replace'))
            parser.exit(1, 'Git whitespace check failed.\n')
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            message = error.stderr.decode(errors='replace').strip()
        else:
            message = str(error)
        parser.exit(1, f'Code checks failed: {message}\n')
    print(f'Code checks passed ({count} files).')


if __name__ == '__main__':
    main()
