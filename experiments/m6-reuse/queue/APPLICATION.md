# Application brief · Job queue

This is the description given to the developer of the second workload. It says what the application must do. Everything about the read service comes from the [service contract](../../../docs/architecture/read-service.md).

## What to build

A small job queue for two tenants, A and B. Each tenant has its own instance in its own protection domain. An instance starts, asks the read service how many jobs it may admit, fills its queue once and then stays idle.

Write it in Rust without the standard library, for `aarch64-unknown-none-softfloat`. You may build one program twice or write two programs. Also write the Microkit system description that connects both instances to the unchanged `service.elf`.

## Rules

Each instance has the same fixed list of 40 synthetic jobs, numbered 1 to 40. A job is urgent if its number is a multiple of 5. The queue has room for 32 jobs.

1. Read your own tenant's key 0. This is the job limit.

   | Answer | Mode | Job limit |
   | --- | --- | --- |
   | Value above zero | 1, limited | The value, but never more than 32 |
   | Value of zero | 2, paused | 0 |
   | Missing | 3, default | 4 |
   | Denied, or a reply that breaks the contract | 4, closed | 0 |

2. Tenant A also reads its key 2. This is the most urgent jobs it may admit. Use 2 if the answer is Missing. Use 0 if the answer is Denied or breaks the contract. Tenant B may not read its key 2. It uses 2 without asking.
3. Go through the jobs in order. Admit a job if the job limit allows it and, when the job is urgent, the urgent limit allows it too. Refuse it otherwise.
4. Tenant A then makes one deliberate request for tenant B's key 0. It must be denied. Whatever the answer is, the queue must not change.

## Result array

A test observer reads the outcome from memory. Export one array with this exact name and type, and fill every word with `u64::MAX` in its initial value:

```rust
#[unsafe(no_mangle)]
pub static mut QUEUE_RESULT: [u64; 12] = [u64::MAX; 12];
```

| Word | Content |
| --- | --- |
| 0 | 1 once the instance has started, 2 when all other words are final |
| 1, 2 | Status and value words of the key 0 reply |
| 3 | Mode from rule 1 |
| 4, 5 | Jobs admitted and jobs refused |
| 6 | Sum of the admitted job numbers |
| 7 | Urgent jobs admitted |
| 8, 9 | A only. Status and value words of the key 2 reply |
| 10, 11 | A only. Status and value words of the reply to the request for B's key 0 |

Compute words 4 to 7 from the queue after rule 4, not before it. B leaves words 8 to 11 unchanged. If a reply breaks the contract, store 255 as its status.

When word 0 is 2, call an exported function named `queue_done` that is never inlined and never returns.

## What to hand back

- The source files, the system description and the exact build commands
- The linked ELFs and the image, with SHA-256 digests
- A log of every question you had, every guess you made and every build or check that failed, including what in the supplied documents was missing, unclear or wrong
