"""Embedded in both cold observers. Only the synthetic DoneTick task is in scope."""


def completion_record(sql):
    import hashlib
    import json
    import re

    if not __debug__:
        raise RuntimeError('optimized witness refused')
    # Keep the outer joins: a second task without history, an extra skipped
    # event or a missing assignee must not silently disappear from the result.
    record, = sql("""SELECT json_build_array(c.name,c.id,h.id,h.completed_by,u.username,
        (extract(epoch FROM h.due_date)*1000000)::bigint,
        (extract(epoch FROM c.next_due_date)*1000000)::bigint,
        (extract(epoch FROM h.performed_at)*1000000)::bigint,
        c.frequency_type='daily' AND h.status=1 AND c.assigned_to=h.completed_by AND h.assigned_to=h.completed_by)
        FROM public.chores c LEFT JOIN public.chore_histories h ON c.id=h.chore_id
        LEFT JOIN public.users u ON u.id=h.completed_by WHERE c.name LIKE 'Water basil %'""")
    row = json.loads(record)
    assert len(row) == 9 and row.pop() is True
    assert re.fullmatch('Water basil [a-f0-9]{10}', row[0]) and row[4] == 'taskdoer'
    assert all(type(n) is int and 0 < n < 2**53 for n in row[1:4] + row[5:])
    assert row[6] - row[5] == 86_400_000_000
    # Browser-supplied pin, never learned from the recovered database.
    digest = hashlib.sha256(json.dumps(row, separators=(',', ':')).encode('ascii')).hexdigest()
    return hashlib.sha256(row[0].encode('ascii')).hexdigest(), digest


def acknowledged(sql):
    task,digest = completion_record(sql)
    assert digest == '@OWNER_COMPLETION@'
    return task,digest
