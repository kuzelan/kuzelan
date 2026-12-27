"""What the job queue must ask and record, worked out from queue/APPLICATION.md."""

DENIED, MISSING, VALUE = 0, 1, 2
UNSET = 2**64 - 1
# Each tenant's requests in order, as claimed tenant and key.
REQUESTS = {"A": [(0, 0), (0, 2), (1, 0)], "B": [(1, 0)]}
# The service contract's answers from the original table.
ANSWERS = {"A": [(VALUE, 11), (MISSING, 0), (DENIED, 0)], "B": [(VALUE, 22)]}


def expected(answers):
    """Return the QUEUE_RESULT that follows from one tenant's answers."""
    (status, value), *others = answers
    if status == VALUE:
        mode, limit = (1, min(value, 32)) if value else (2, 0)
    else:
        mode, limit = {MISSING: (3, 4), DENIED: (4, 0)}[status]
    urgent_limit = 2
    if others:
        urgent_limit = {VALUE: others[0][1], MISSING: 2, DENIED: 0}[others[0][0]]
    queue = []
    for job in range(1, 41):
        urgent = sum(admitted % 5 == 0 for admitted in queue)
        if len(queue) < limit and (job % 5 or urgent < urgent_limit):
            queue.append(job)
    return (2, status, value, mode, len(queue), 40 - len(queue), sum(queue),
            sum(job % 5 == 0 for job in queue),
            *([word for answer in others for word in answer] or [UNSET] * 4))
