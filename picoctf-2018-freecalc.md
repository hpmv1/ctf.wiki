I'm new to security, so I did not even know about fastbins when I was tackling this challenge. So my solution only uses the most basic understanding of fastbins: each size has a LIFO freelist. It does not even make use of double-free. As a result the solution may not be the shortest, but I thought it'd be interesting to share anyway.

# The source

First a few observations about the source:

* The definition of a function is rather liberal: it can be any sequence of ops, including function definitions themselves. Note that if we do include a `FUNC_DEF` op, its `funcdef` is parsed right away, so we get a single instance of the `funcdef`. For example, `: A 1 : B 1 0` will create a `funcdef` for `B` right away, and then when running `A` later, `B` is defined. If at that point `B` is already defined, however, this `funcdef` will be freed, but `A` still holds a reference to it, leading to a use-after-free opportunity.

   * How do we take advantage of this though? We need to invoke the freed `funcdef` to make use of any overwritten values, but when a function is stored in `functions[FMAX]`, the pointer to `funcdef` as well as its `name` and `ops` pointers are never replaced, so our freed function doesn't go into the `functions` array. So to make that work, we need to overwrite `A`'s `name` field to point to some other name and then redefine the function again, and then we need to invoke it by the new name.

* There are four places in the code that print some values (without exiting right away), let's see if any can be used to leak address information:

   1. (L1) `printf("Invalid operation '%s'\n", op_string);` in `parse_op`. This is not too useful because the string is user-supplied.
   2. (L2) `printf("Running %s\n", f->name);` in `run_op`. This can leak memory if we can control `funcdef`'s `name`.
   3. (L3) `printf("Invalid operation '%ld'\n", op->t);` in `run_op`. This can leak if we control `funcdef`'s `ops` to point to arbitrary memory, which will likely have its first 8 bytes not be <= 8 and then we print out the value.  We do have to make sure `opcount` is small enough to not cause a segfault.
   4. (L4) `printf("%ld\n", s1);` in `run_op` as a result of the `=` operation. This can leak if we control an `operation`'s `v`. Since `v` is a union of a `long` and a `funcdef_t*`, this is an opportunity to leak heap address if we can somehow make change the operation's type from a `FUNCTION` or `FUNCDEF` to something like `CONSTANT`.

* There appears to be only one place where we can write memory: the `memcpy` call in `define_function`. So we'll eventually need to make `oldf->ops` point to a GOT address and `f->ops` point to some place with `system` address, such as a `stack_el`.


# Heap Leak
The official hint tells us we should leak both a heap and libc address. Let's first see how we can leak a heap address:

* `0 0` to push two zeros to the stack. We'll use this later.
* `: F 1 0` to define `F`.
* `: G 1 : F 1 0` to define an `G` that defines `F` when called. We'll denote this instance of `F` as `F'`.
* `G` to redefine `F`; this frees `F'` and its `name` and `ops` but has no other effect. Note that `F'` is freed last.
* `4194322` to push an element to the stack. This allocates the same memory as `F'` and overwrites its `name` to some arbitrary string (in this case I picked 0x400012 which happens to be ">"), and overwrites its `ops` to the next stack element, which is the second `0` we pushed at the beginning. That is interpreted as an operation `CONSTANT` whose value is the address of the next stack element (the first `0` we pushed).
* `G` to define `F'` again but now it has the name `>`, so it gets added to the `functions` array without freeing anything.
* `>` to invoke `F'` which pushes the address of the first `0` stack element, which is a heap address.
* `=` to print it out.

# libc leak
To leak libc we need to supply an arbitrary address ourselves; not only that, but we also need to dereference the address before printing it. L2 (printf of the function's name) is the only one that dereferences, so we'll use that.

* `0 0 : F 1 0 : G 1 : F 1 0 G 4194322 G`: So far the same as the heap leak. We've defined `>` whose memory is aliased to the first stack element.
* `: H 1 >` to define a function `H` that simply calls `>`. We do this because the next step will change the name of the function so we can't call it directly anymore. By defining `H`, we eagerly store a pointer to the function `>`, so we can invoke it directly later.
* `= 6298512` to pop the stack element and then push a new one with 0x601b90 (GOT of `puts`) as the value. This overwrites `>`'s name to the address of `puts`.
* `H` to invoke the function, which prints the name of the function (address of `puts`), and also puts the address of the first stack element to the stack.
* `=` to print the heap address.

So with that, we managed to leak both libc and heap addresses at the same time.

# Writing to GOT
This is tricky. We need to invoke `memcpy(<GOT addr>, <ptr to ptr to system>, ...)`, so we need to control `ops` of both the old and new function, and to do that we need some struct to alias the memory and place a user-controlled value at the +8 position, and the only one that works is `operation` which has a `v` we control. However, if we alias a `funcdef` with an `operation`, the operation type aliases the name pointer, but none of 0 - 8 are valid pointers, and we need to reference the function by name in order to redefine it to call `memcpy`. So that doesn't work.

`stack_el` also seems to not work because the `next` pointer is not controlled by us... or is it? It turns out we can! 

