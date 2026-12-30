# Rust Coding Standards (Mandatory)

Every file, module, type, trait, function, and test written in Rust in this workspace MUST strictly adhere to all rules below without exception.

## Type Safety
- Explicit types on all public function signatures and struct fields
- Use newtypes for domain primitives: `struct UserId(String)`, `struct Cents(i64)`
- Make invalid states unrepresentable — encode invariants in the type system
- Use enums with data for closed sets of variants and state machines
- Use `Option<T>` over sentinel values; use `Result<T, E>` over error codes
- Never `unwrap()` or `expect()` outside tests and provable invariants
- Use `NonZeroU32`, `NonEmpty`, and similar constrained types where applicable
- Prefer `impl Trait` in argument position for simple generics, named generics when the type is referenced
- Use `PhantomData` for typestate patterns
- Use `#[non_exhaustive]` on public enums and structs that may grow

## Ownership & Borrowing
- Accept borrowed types in parameters: `&str` over `String`, `&[T]` over `Vec<T>`
- Return owned types from constructors and transformations
- Use `Cow<'_, str>` when a function may or may not allocate
- Avoid `Rc<RefCell<T>>` unless shared mutation is genuinely required
- Use `Arc<T>` for shared immutable data across threads, `Arc<Mutex<T>>` only when mutation is needed
- Prefer moving over cloning; clone deliberately, never to silence the borrow checker
- Keep lifetimes elided where possible; name them only when required

## Data Structures
- Derive `Debug`, `Clone`, `PartialEq` on data types by default
- Derive `Eq`, `Hash` when used as map keys
- Derive `Default` when a sensible zero value exists
- Add `serde::Serialize` / `Deserialize` with `#[serde(rename_all = "camelCase")]` where serialized
- Use `Vec<T>` for ordered data, `HashMap<K, V>` for lookups, `BTreeMap` when ordering matters
- Preallocate with `Vec::with_capacity(n)` when size is known
- Use `&'static str` for fixed strings, `String` only when ownership is needed

## Traits & Abstraction
- Define small, focused traits at the consumer boundary
- Use generics for static dispatch, `dyn Trait` for runtime polymorphism
- Implement `From` / `TryFrom` for conversions, never ad-hoc `to_x()` methods
- Implement `Display` for user-facing output, `Debug` for diagnostics
- Use `AsRef<T>` and `Into<T>` in parameters for ergonomic APIs
- Use extension traits to add methods to foreign types
- Prefer composition over deep trait hierarchies

## Code Organization
- Organize modules by domain or cohesive feature (`user.rs`, `billing.rs`), not one file per type
- Keep tightly coupled domain types, newtypes, DTOs, errors, traits, and services together in the same module
- Declare modules in `lib.rs` / `main.rs`; avoid `mod.rs` and keep the module tree shallow
- Put each video provider in `src/providers/<name>.rs` plus `src/providers/<name>/`; `build.rs` declares and mounts them, so never list providers in `lib.rs` or `main.rs`
- Name provider helper files by job, using the names in `CONTRIBUTING.md` (`catalog.rs`, `session.rs`, `cipher.rs`, `source.rs`, `playlist.rs`, …)
- Prefer fewer, fuller files; split into a submodule directory (`user/repository.rs`) only when a file has clearly distinct responsibilities, not because of its length
- Use explicit `pub use` re-exports to define a flat, ergonomic public API
- Keep everything private or `pub(crate)` unless it belongs to the public surface
- Group imports: `std` → external crates → `crate`/`super`/`self`
- Order in a module: imports → constants → errors → types → traits → impls → free functions → tests
- Keep functions focused and under ~50 lines; extract pure helper functions

## File Naming
- Files/modules: snake_case named after the domain or responsibility (`user.rs`, `payment_gateway.rs`)
- Types/traits/enum variants: PascalCase (`UserService`, `Status::Active`)
- Functions/variables/fields: snake_case (`find_by_id`)
- Constants/statics: SCREAMING_SNAKE_CASE (`MAX_RETRY_ATTEMPTS`)
- Minimize abbreviations — use full descriptive names

## Error Handling
- Use `thiserror` for library error enums, `anyhow` for binary/application errors
- Return `Result<T, E>` from any fallible operation; never panic in library code
- Use `#[from]` for automatic conversions and `?` for propagation
- Use `.context("...")` / `.with_context(|| ...)` to add detail as errors bubble up
- Error messages: lowercase, no trailing punctuation, describe the failed operation
- Implement `std::error::Error` via `thiserror`, with `#[source]` for chaining
- Use `#[non_exhaustive]` on public error enums
- Reserve `panic!`, `unreachable!`, `todo!` for genuine programmer errors
- Never use `unwrap()` or `expect()` in production paths; if an invariant makes it safe, restructure so the compiler knows

## Async
- Use `tokio` unless another runtime is specified
- Mark futures `Send` where they cross task boundaries
- Never block in async code — use `spawn_blocking` for CPU-bound or blocking IO work
- Use `tokio::select!` for cancellation and racing
- Propagate cancellation via `CancellationToken` or dropping the future
- Use `JoinSet` for dynamic sets of tasks; handle `JoinError`
- Apply timeouts with `tokio::time::timeout` on every outbound call
- Avoid holding a `std::sync::Mutex` across an `.await`; use `tokio::sync::Mutex` if needed

## Concurrency
- Prefer message passing (`mpsc`, `broadcast`) over shared mutable state
- Use `Arc<Mutex<T>>` or `RwLock` only when shared mutation is required
- Keep lock scopes minimal; never `.await` while holding a lock
- Use `parking_lot` locks for lower overhead in sync contexts
- Use atomics for simple counters and flags
- Ensure every spawned task has a shutdown path

## Resource Management
- Rely on RAII — implement `Drop` for cleanup that must always run
- Use guard types for scoped state changes
- Close/flush explicitly when errors matter; `Drop` cannot return a `Result`

## Configuration
- Load config from environment or files, validate at startup, fail fast
- Use a typed config struct

## Documentation Style
- Use unnumbered, proper title-case headings with clean hierarchy (`#`, `##`, `###`).
- Prefer compact, scannable Markdown tables over walls of `- **Label:** description` bullet lists.
- Keep paragraphs short and direct under `###` subheadings; avoid filler prose, em dashes (`—`), and ASCII arrows (`->`) in prose.
- Keep benchmark tables strictly numerical with title-cased headers and separate **Warm** and **Cold** columns.
