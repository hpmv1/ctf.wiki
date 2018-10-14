I'm new to security, so I did not even know about fastbins when I was tackling this challenge. So my solution only uses the most basic understanding of fastbins: each size has a LIFO freelist. It does not even make use of double-free. As a result the solution may not be the shortest, but I thought it'd be interesting to share anyway.

First a few observations about the source:

* The definition of a function is rather liberal: it can be any sequence of ops, including function definitions themselves. Note that if we do include a `FUNC_DEF` op, its `funcdef` is parsed right away, so we get a single instance of the `funcdef`. For example, `: A 1 : B 1 0` will create a `funcdef` for `B` right away, and then when running `A` later, `B` is defined. If at that point `B` is already defined, however, this `funcdef` will be freed, but `A` still holds a reference to it, leading to a use-after-free opportunity.
* There are four places in the code that print some values (without exiting right away), let's see if any can be used to leak address information:

   1. `printf("Invalid operation '%s'\n", op_string);` in `parse_op`. This is not too useful because the string is user-supplied.
   2. `printf("Running %s\n", f->name);` in `run_op`. This can leak memory if we can control `funcdef`'s `name`.
   3. `printf("Invalid operation '%ld'\n", op->t);` in `run_op`. This can leak if we control `funcdef`'s `ops` to point to arbitrary memory, which will likely have its first 8 bytes not be <= 8 and then we print out the value.  We do have to make sure `opcount` is small enough to not cause a segfault.
   4. `printf("%ld\n", s1);` in `run_op` as a result of the `=` operation. This can leak if we control an `operation`'s `v`. Since `v` is a union of a `long` and a `funcdef_t*`, this is an opportunity to leak heap address if we can somehow make change the operation's type from a `FUNCTION` or `FUNCDEF` to something like `CONSTANT`.





