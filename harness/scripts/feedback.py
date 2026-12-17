#!/usr/bin/env python3
# Harness friction log: any agent observing a recurring problem can
# record an entry (append-only). Only the user decides (adopt/dismiss).
# Store: data/harness-feedback.json (never edited by hand).
import argparse
import contextlib
import datetime
import fcntl
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
STORE = ROOT / 'data/harness-feedback.json'
LOCK = ROOT / 'data/harness-feedback.lock'


@contextlib.contextmanager
def locked():
    """EXCLUSIVE flock around a read-modify-write (parallel workers)."""
    STORE.parent.mkdir(parents=True, exist_ok=True)
    fd = open(LOCK, 'w')
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        yield load()
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        fd.close()
CATEGORIES = ['report-format', 'internal-refs', 'ascii-chars', 'dropdown-cwe',
              'id-collision', 'queue-race', 'tooling', 'other',
              # legacy labels still present in older stores: keep them
              # listable/validatable so old entries do not disappear
              'outil', 'autre']


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def load():
    if STORE.exists():
        return json.loads(STORE.read_text(encoding='utf-8'))
    return {'version': 1, 'entries': []}


def save(db):
    STORE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STORE.with_suffix(".tmp")
    tmp.write_text(json.dumps(db, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    tmp.replace(STORE)  # atomic write, same convention as findings/claims


def next_id(db):
    day = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d')
    n = sum(1 for e in db['entries'] if e['id'].startswith(f'fbd-{day}')) + 1
    return f'fbd-{day}-{n:03d}'


def cmd_add(a):
    if a.category not in CATEGORIES:
        sys.exit(f'unknown category. Choices: {", ".join(CATEGORIES)}')
    with locked() as db:
        entry = {
            'id': next_id(db),
            'created_at': now(),
            'author': a.author or 'unknown',
            'source': a.source or '',
            'category': a.category,
            'observation': a.observation,
            'proposed_change': a.proposed_change or '',
            'status': 'pending',
            'decision': None,
            'decided_at': None,
        }
        db['entries'].append(entry)
        save(db)
    print(f'entry recorded: {entry["id"]} [{entry["category"]}] (status=pending, '
          f'decision reserved to the user)')


def cmd_list(a):
    db = load()
    entries = db['entries']
    if a.status:
        entries = [e for e in entries if e['status'] == a.status]
    if a.category:
        entries = [e for e in entries if e['category'] == a.category]
        groups = [(a.category, entries)]
    else:
        groups = [(c, [e for e in entries if e['category'] == c]) for c in CATEGORIES]
    for c, sub in groups:
        if sub and not a.category:
            print(f'-- {c} ({len(sub)})')
        for e in sub:
            mark = {'pending': '*', 'adopted': '+', 'dismissed': 'x'}.get(e['status'], '?')
            print(f'  [{mark}] {e["id"]} {e["created_at"][:10]} ({e["author"]}) '
                  f'{e["observation"][:100]}')
    if not entries:
        print('(no entry)' if not a.status else f'(no entry status={a.status})')


def cmd_show(a):
    db = load()
    for e in db['entries']:
        if e['id'] == a.id:
            print(json.dumps(e, indent=2, ensure_ascii=False))
            return
    sys.exit(f'unknown entry: {a.id}')


def cmd_resolve(a):
    if not (a.adopt or a.dismiss):
        sys.exit('--adopt or --dismiss required')
    with locked() as db:
        _resolve(db, a)


def _resolve(db, a):
    for e in db['entries']:
        if e['id'] == a.id:
            if e['status'] != 'pending':
                sys.exit(f'entry {a.id} already resolved ({e["status"]})')
            e['status'] = 'adopted' if a.adopt else 'dismissed'
            e['decision'] = a.decision or ('adopted' if a.adopt else 'dismissed')
            e['decided_at'] = now()
            save(db)
            print(f'{a.id} -> {e["status"]}: {e["decision"]}')
            if a.adopt:
                print('proposal to apply:')
                print(e.get('proposed_change') or '(no textual proposal)')
            return
    sys.exit(f'unknown entry: {a.id}')


def cmd_repair(a):
    """Backfill decided_at on legacy resolved entries missing it (uses
    created_at as the conservative fallback)."""
    fixed = []
    with locked() as db:
        for e in db['entries']:
            if e.get('status') != 'pending' and not e.get('decided_at'):
                e['decided_at'] = e.get('created_at') or now()
                fixed.append(e['id'])
        if fixed:
            save(db)
    if fixed:
        print('decided_at backfilled: ' + ', '.join(fixed))
    else:
        print('nothing to repair')


def cmd_validate(a):
    db = load()
    errs = []
    ids = [e['id'] for e in db['entries']]
    if len(ids) != len(set(ids)):
        errs.append('duplicate ids')
    for e in db['entries']:
        if e.get('status') not in ('pending', 'adopted', 'dismissed'):
            errs.append(f'{e["id"]}: invalid status')
        if e.get('status') != 'pending' and not e.get('decided_at'):
            errs.append(f'{e["id"]}: resolved without decided_at')
        if not e.get('observation'):
            errs.append(f'{e["id"]}: empty observation')
    if errs:
        print('ERRORS:'); [print('  ' + x) for x in errs]; sys.exit(1)
    pending = sum(1 for e in db['entries'] if e['status'] == 'pending')
    print(f'OK: {len(db["entries"])} entries, {pending} pending')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='cmd', required=True)

    p = sub.add_parser('add', help='record a friction point (append-only, user decision)')
    p.add_argument('--category', required=True, choices=CATEGORIES)
    p.add_argument('--observation', required=True, help='what happened (concrete)')
    p.add_argument('--proposed-change', default='', help='suggested rule or patch, ready to paste')
    p.add_argument('--source', default='', help='originating task or finding')
    p.add_argument('--author', default='', help='model/agent recording the entry')
    p.set_defaults(fn=cmd_add)

    p = sub.add_parser('list', help='list the entries')
    p.add_argument('--status', choices=['pending', 'adopted', 'dismissed'])
    p.add_argument('--category', choices=CATEGORIES)
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser('show', help='details of an entry')
    p.add_argument('id')
    p.set_defaults(fn=cmd_show)

    p = sub.add_parser('resolve', help='decide (user only)')
    p.add_argument('id')
    p.add_argument('--adopt', action='store_true')
    p.add_argument('--dismiss', action='store_true')
    p.add_argument('--decision', default='', help='free-form reason')
    p.set_defaults(fn=cmd_resolve)

    p = sub.add_parser('repair', help='backfill decided_at on legacy resolved entries')
    p.set_defaults(fn=cmd_repair)

    p = sub.add_parser('validate', help='store consistency')
    p.set_defaults(fn=cmd_validate)

    a = ap.parse_args()
    a.fn(a)


if __name__ == '__main__':
    main()
