I'm new to security, so I did not even know about fastbins when I was tackling this challenge. So my solution only uses the most basic understanding of fastbins: each size has a LIFO freelist. It does not even make use of double-free. As a result the solution may not be the shortest, but I thought it'd be interesting to share anyway.

# The source

First a few observations about the source:

* The definition of a function is rather liberal: it can be any sequence of ops, including function definitions themselves. Note that if we do include a `FUNC_DEF` op, its `funcdef` is parsed right away, so we get a single instance of the `funcdef`. For example, `: A 1 : B 1 0` will create a `funcdef` for `B` right away, and then when running `A` later, `B` is defined. If at that point `B` is already defined, however, this `funcdef` will be freed, but `A` still holds a reference to it, leading to a use-after-free opportunity.

   * How do we take advantage of this though? We need to invoke the freed `funcdef` to make use of any overwritten values, but when a function is stored in `functions[FMAX]`, the pointer to `funcdef` as well as its `name` and `ops` pointers are never replaced, so our freed function doesn't go into the `functions` array. So to make that work, we need to overwrite `A`'s `name` field to point to some other name and then redefine the function again, and then we need to invoke it by the new name.

* There are four places in the code that print some values (without exiting right away), let's see if any can be used to leak address information:

   1. `printf("Invalid operation '%s'\n", op_string);` in `parse_op`. This is not too useful because the string is user-supplied.
   2. `printf("Running %s\n", f->name);` in `run_op`. This can leak memory if we can control `funcdef`'s `name`.
   3. `printf("Invalid operation '%ld'\n", op->t);` in `run_op`. This can leak if we control `funcdef`'s `ops` to point to arbitrary memory, which will likely have its first 8 bytes not be <= 8 and then we print out the value.  We do have to make sure `opcount` is small enough to not cause a segfault.
   4. `printf("%ld\n", s1);` in `run_op` as a result of the `=` operation. This can leak if we control an `operation`'s `v`. Since `v` is a union of a `long` and a `funcdef_t*`, this is an opportunity to leak heap address if we can somehow make change the operation's type from a `FUNCTION` or `FUNCDEF` to something like `CONSTANT`.

* There appears to be only one place where we can write memory: the `memcpy` call in `define_function`. So we'll eventually need to make `oldf->ops` point to a GOT address and `f->ops` point to some place with `system` address, such as a `stack_el`.


# Heap Leak
The official hint tells us we should leak both a heap and libc address. Let's first see how we can leak a heap address:

* `0 0` to push two zeros to the stack. We'll use this later.
* `: G 1 : F 1 0` to define an `G` that defines `F` when called. We'll denote this instance of `F` as `F1`.
* `: F 1 0` to define `F` (this is the first definition of `F`). We'll denote this instance as `F2`.
* `G` to redefine `F`; this frees `F1` but has no other effect.
* `4194322` to push an element to the stack. This allocates the same memory as `F1` and overwrites its `name` to some arbitrary string (in this case I picked 0x400012 which happens to be ">"), and overwrites its `ops` to the next stack element, which is the second `0` we pushed at the beginning. That is interpreted as an operation `CONSTANT` whose value is the address of the next stack element (the first `0` we pushed).
* `>` to invoke `F1` which pushes the address of the first `0` stack element, which is a heap address.
* '=' to print it out.

