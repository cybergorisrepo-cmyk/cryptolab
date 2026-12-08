# Notebook language reference

The **Notebook** tab (`--tab notebook`) is a MATLAB-style scratchpad for number theory. You type one line, press
Enter, and the result is printed underneath. Every integer has **arbitrary precision** — `2^521 - 1` is computed
exactly — so the Notebook is a good place to try RSA, Diffie–Hellman and other textbook number theory by hand. It can
also tabulate expressions, draw inline plots, hash text and manipulate bits, and it can open and save scripts.

This page is the complete specification of the language: how input is split into tokens, the grammar, operator
precedence, value types, every built-in function, the limits that keep the app responsive, and the commands.

The implementation lives in [`crates/cryptolab-core/src/notebook.rs`](../crates/cryptolab-core/src/notebook.rs) (lexer,
parser, evaluator, function table) and uses the number theory in
[`nt.rs`](../crates/cryptolab-core/src/nt.rs). If this document and the code ever disagree, the code wins — please
open an issue.

> [!WARNING]
> `rsa(bits)` and anything else you build in the Notebook is **EXPERIMENTAL — educational only, not for production**.
> The Notebook's number theory is not constant-time and has no padding schemes. Real systems use vetted libraries
> (RSA-OAEP/PSS, X25519, ML-KEM, ML-DSA).

## Contents

- [Quick tour](#quick-tour)
- [1. Lines, statements and comments](#1-lines-statements-and-comments)
- [2. Lexical grammar (tokens)](#2-lexical-grammar-tokens)
- [3. Syntax (EBNF)](#3-syntax-ebnf)
- [4. Operator precedence](#4-operator-precedence)
- [5. Types and values](#5-types-and-values)
- [6. Operator semantics](#6-operator-semantics)
- [7. Variables and `ans`](#7-variables-and-ans)
- [8. Built-in functions](#8-built-in-functions)
- [9. Commands](#9-commands)
- [10. Limits](#10-limits)
- [11. Error messages](#11-error-messages)
- [12. Worked examples](#12-worked-examples)
- [13. Scripts, export and saved history](#13-scripts-export-and-saved-history)

## Quick tour

```text
>> p = 61; q = 53; n = p*q          # several statements on one line
3233
>> phi = (p-1)*(q-1)
3120
>> d = modinv(17, phi)               # built-in function call
2753
>> modpow(modpow(65, 17, n), d, n)   # textbook RSA round trip
65
>> ans + 1                           # ans = the previous result
66
>> [2, 3, 5][-1]                     # lists, negative indexing
5
```

## 1. Lines, statements and comments

Processing of one input line happens in this order:

```mermaid
flowchart TD
    line["input line"] --> cmd{"whole line is<br/>help / clear / vars?"}
    cmd -- yes --> command["command"]
    cmd -- no --> split["split on ';' outside quotes<br/>skip empty and '#' statements"]
    split --> stmt{"IDENT '=' ... ?"}
    stmt -- yes --> assign["assignment: evaluate right side,<br/>store in variable"]
    stmt -- no --> expr
    assign --> expr
    subgraph LEVELS["expression levels (lowest binds loosest; max nesting 128)"]
        direction TB
        expr["expr"] --> l1["1  ||"]
        l1 --> l2["2  &&"]
        l2 --> l3["3  == != < <= > >="]
        l3 --> l4["4  + -"]
        l4 --> l5["5  * / %"]
        l5 --> l6["6  unary - + !"]
        l6 --> l7["7  ^ **  (right-assoc)"]
        l7 --> l8["8  postfix x[i]"]
        l8 --> prim["primary: number, string, true/false,<br/>variable, f(args), (expr), [list]"]
    end
    prim --> val["Value: Int | Bool | Str | List | Plot"]
    val --> ans["stored in ans,<br/>printed in the history"]
```

<sub>Source: [`diagrams/notebook-grammar.mmd`](diagrams/notebook-grammar.mmd) · Rendered: [`notebook-grammar.svg`](diagrams/notebook-grammar.svg)</sub>

1. **Commands.** If the whole trimmed line is `help`, `help()`, `clear`, `clear()`, `vars`, `who` or `whos`, it is a
   [command](#9-commands) and nothing else happens.
2. **Statements.** Otherwise the line is split on `;` characters that are *outside* string quotes. Each piece is one
   statement. Empty pieces and pieces that start with `#` are skipped.
3. **Evaluation.** Statements run left to right. If any statement fails, the whole line stops with that error
   (variables assigned by earlier statements on the same line keep their new values).
4. **Result.** The value of the *last* statement is printed and stored in `ans`.

**Comments** start with `#` and run to the end of the statement. Note that splitting on `;` happens *before*
comments are removed, so a `;` inside a comment still starts a new statement: `1 # a; 2` evaluates `2`. Keep `;` out
of comments.

## 2. Lexical grammar (tokens)

Whitespace (spaces, tabs) between tokens is ignored. The lexer recognises:

| Token | Rule | Examples |
|---|---|---|
| Decimal integer | a digit, then digits or `_` | `42`, `1_000_000` |
| Hex integer | `0x` or `0X`, then hex digits or `_` | `0xff`, `0xDEAD_BEEF` |
| Binary integer | `0b` or `0B`, then `0`/`1` or `_` | `0b1010` |
| Identifier | a letter (any Unicode letter) or `_`, then letters, digits or `_` | `p`, `n2`, `_tmp`, `phi` |
| String | `"` … `"` or `'` … `'` — no escape sequences; the other quote character may appear inside | `"hi"`, `'say "hi"'` |
| Two-character operators | `==` `!=` `<=` `>=` `**` `&&` `\|\|` | |
| One-character operators | `+` `-` `*` `/` `%` `^` `<` `>` `!` `=` | |
| Punctuation | `(` `)` `[` `]` `,` | |
| Comment | `#` to the end of the statement | `# note` |

Details worth knowing:

- Integer literals are always non-negative; `-5` is the unary minus operator applied to `5`.
- `**` is lexed as the same token as `^` (power).
- A digit sequence stops at the first character that is not a valid digit, so `12ab` is the number `12` followed by
  the identifier `ab` — which is a syntax error (`unexpected 'ab'`).
- `0x` with no digits is an error: `bad number '0x'`.
- `true` and `false` are identifiers that the parser turns into boolean literals.
- Any other character (for example `&`, `|`, `$`, `{`) is an error: `unexpected character '&'`.

### EBNF of the tokens

```ebnf
digit      = "0" | "1" | ... | "9" ;
hexdigit   = digit | "a" ... "f" | "A" ... "F" ;
number     = digit , { digit | "_" }
           | "0" , ( "x" | "X" ) , hexdigit , { hexdigit | "_" }
           | "0" , ( "b" | "B" ) , ( "0" | "1" ) , { "0" | "1" | "_" } ;
ident      = ( letter | "_" ) , { letter | digit | "_" } ;
string     = '"' , { any character except '"' } , '"'
           | "'" , { any character except "'" } , "'" ;
comment    = "#" , { any character } ;
```

## 3. Syntax (EBNF)

```ebnf
line        = command | statement , { ";" , statement } ;
command     = "help" | "help()" | "clear" | "clear()" | "vars" | "who" | "whos" ;
statement   = [ assignment | expr ] ;            (* empty statements are skipped *)
assignment  = ident , "=" , expr ;               (* only at the start of a statement *)

expr        = or_expr ;
or_expr     = and_expr , { "||" , and_expr } ;
and_expr    = cmp_expr , { "&&" , cmp_expr } ;
cmp_expr    = add_expr , { ( "==" | "!=" | "<" | "<=" | ">" | ">=" ) , add_expr } ;
add_expr    = mul_expr , { ( "+" | "-" ) , mul_expr } ;
mul_expr    = power , { ( "*" | "/" | "%" ) , power } ;
power       = prefix_expr , [ ( "^" | "**" ) , power ] ;   (* right-associative: 2^3^2 = 2^(3^2) *)
prefix_expr = ( "-" | "+" | "!" ) , power                 (* the operand may contain ^ : -2^2 = -(2^2) *)
            | postfix ;
postfix     = primary , { "[" , expr , "]" } ;
primary     = number | string | "true" | "false"
            | ident , "(" , [ expr , { "," , expr } ] , ")"   (* function call *)
            | ident                                           (* variable *)
            | "(" , expr , ")"
            | "[" , [ expr , { "," , expr } ] , "]" ;         (* list *)
```

The implementation is a precedence-climbing parser, which is equivalent to the grammar above. Two consequences to
remember:

- **Comparisons chain left to right**: `1 < 2 < 3` means `(1 < 2) < 3`, which is an error because `true` is not an
  integer. Write `1 < 2 && 2 < 3`.
- **A prefix operator takes a power expression as its operand**: `-2^2` is `-(2^2) = -4` (as in mathematics and
  MATLAB), and `!x == y` is `(!x) == y`.

Expressions may be nested at most **128 levels** deep (parentheses, brackets, prefix operators and powers each count
a level); deeper input fails with `expression nested too deeply (limit 128 levels)` instead of overflowing the stack.

Assignment is a statement, not an expression: `a = b = 3` is an error, and there is no indexed assignment
(`x[0] = 1` is an error). To change a list, build a new one from its parts, e.g. `x = [9] + [x[1], x[2]]` (there is no
slicing syntax).

## 4. Operator precedence

From **lowest** (binds loosest) to **highest**:

| Level | Operators | Associativity | Example | Means |
|---|---|---|---|---|
| 1 | `\|\|` | left | `a \|\| b && c` | `a \|\| (b && c)` |
| 2 | `&&` | left | `x > 0 && isprime(x)` | `(x > 0) && isprime(x)` |
| 3 | `==` `!=` `<` `<=` `>` `>=` | left | `a + 1 == b` | `(a + 1) == b` |
| 4 | `+` `-` | left | `10 - 3 - 2` | `(10 - 3) - 2 = 5` |
| 5 | `*` `/` `%` | left | `2 + 3 * 4` | `2 + (3 * 4) = 14` |
| 6 | unary `-` `+` `!` | prefix | `-2^2` | `-(2^2) = -4` |
| 7 | `^` `**` | **right** | `2^3^2` | `2^(3^2) = 512` |
| 8 | indexing `x[i]` | postfix | `-x[0]` | `-(x[0])` |

Parentheses override everything: `(-2)^2 = 4`.

## 5. Types and values

Every expression evaluates to one of five types:

| Type | Written as | Printed as | Truthiness (for `&&`, `\|\|`, `!`) |
|---|---|---|---|
| **Int** | `42`, `0xff`, `-7` | decimal: `-7` | non-zero is true |
| **Bool** | `true`, `false`, results of comparisons | `true` / `false` | itself |
| **Str** | `"text"` or `'text'` | with double quotes: `"text"` | non-empty is true |
| **List** | `[1, "a", [2, 3]]` | `[1, "a", [2, 3]]` | non-empty is true |
| **Plot** | result of `plot`, `scatter`, `bar` | `<line plot "title": 22 points>`, and the chart is drawn under the cell | always true |

- Ints are signed and unbounded (`num-bigint`). There are no floating-point numbers; `/` is integer division.
- Lists may mix types and nest. Indexing is 0-based; negative indices count from the end (`x[-1]` is the last
  element). Strings cannot be indexed.
- A Plot is a value like any other: it can be stored in a variable (`p = plot(ys)`) and compared with `==`, but no
  operator other than `==`/`!=` accepts it.
- There is no implicit conversion: `1 + true` is `expected integer, got boolean`; use `text2int` / `int2text` /
  `hex` / `bin` to convert between strings and numbers.

## 6. Operator semantics

| Operator | Operands | Result |
|---|---|---|
| `a + b` | Int, Int | sum |
| `a + b` | Str, Str | concatenation (`"ab" + "c" = "abc"`) |
| `a + b` | List, List | concatenation (`[1] + [2, 3] = [1, 2, 3]`) |
| `a - b`, `a * b` | Int, Int | difference, product |
| `a / b` | Int, Int | **floor** division: rounds toward −∞. `7/2 = 3`, `-7/2 = -4`. Error if `b = 0`. |
| `a % b` | Int, Int | **floor** modulo: the result has the sign of `b`. `-7 % 3 = 2`, `7 % -3 = -2`. Error if `b = 0`. For a positive modulus the result is always in `0..b-1`. |
| `a ^ b`, `a ** b` | Int, Int | power. `b` must be ≥ 0 and fit in 32 bits, and the estimated result size `bits(a) · b` must be ≤ 4,000,000 bits — see [limits](#10-limits). `0^0 = 1`. |
| `-a`, `+a` | Int | negation / no-op |
| `!a` | any | Bool: the opposite of `a`'s truthiness |
| `a == b`, `a != b` | any, any | structural equality. Values of different types are simply unequal (`1 == true` is `false`), never an error. |
| `<` `<=` `>` `>=` | Int, Int | Bool |
| `a && b` | any, any | Bool. **Short-circuit**: `b` is not evaluated when `a` is false. |
| `a \|\| b` | any, any | Bool. **Short-circuit**: `b` is not evaluated when `a` is true. |
| `x[i]` | List, Int | element `i`; negative `i` counts from the end; error if out of range |

## 7. Variables and `ans`

- `name = expr` evaluates `expr` and stores it in `name` (creating or overwriting it). The value is also the result
  of the statement, so it is printed.
- Using a variable that was never assigned is an error: `undefined variable 'x'`.
- `true` and `false` cannot be assigned (`cannot assign to 'true'`).
- Variables and functions live in separate namespaces. A name followed by `(` is always a function call, so a
  variable may share a name with a function: `phi = 5; phi(36) + phi` gives `17`.
- After every line that produced a value, that value is stored in the variable **`ans`**. `ans` is an ordinary
  variable, so you can read it (`ans * 2`) and even overwrite it; the next line replaces it again.
- `clear` deletes all variables (and the history). `vars` lists them.

## 8. Built-in functions

Conventions used below:

- **n ≥ 0** means the argument must be a non-negative Int; a negative value gives
  `expected non-negative integer, got -5`.
- Passing the wrong number of arguments gives `name() takes N argument(s), got M`.
- Passing the wrong type gives `expected integer, got string` (or `list`, `boolean`).
- Functions marked *varargs* accept either several arguments, `f(a, b, c)`, or a single list, `f([a, b, c])`.
- Typing `help` lists every function with a one-line description; the Notebook tab also has a searchable function
  panel.

### 8.1 Modular arithmetic

#### `modpow(b, e, m)`
`b^e mod m` by square-and-multiply. The result is in `0..m-1`.
- `b` any Int (reduced mod `m` first); `e` any Int; `m` ≥ 1.
- A negative exponent uses the modular inverse: `modpow(b, -e, m) = modinv(b, m)^e mod m`.
- Errors: `modulus must be > 0` (for `m = 0`); `base not invertible for negative exponent`.

```text
>> modpow(5, 117, 19)
1
>> modpow(3, -1, 11)
4
```

#### `mod(a, m)`
`a mod m`, always in `0..m-1`. `m` must be > 0 (`modulus must be > 0`).

```text
>> mod(-7, 3)
2
```

#### `modinv(a, m)`
The inverse `x` of `a` modulo `m` (so `a·x ≡ 1 (mod m)`), computed with the extended Euclidean algorithm. `a` may be
negative (it is reduced mod `m` first). `m` must be > 0.
- Error when `gcd(a, m) ≠ 1`: `6 has no inverse mod 9 (gcd ≠ 1)`.

```text
>> modinv(17, 3120)
2753
```

#### `gcd(a, b, ...)` and `lcm(a, b, ...)` — *varargs*
Greatest common divisor / least common multiple of one or more Ints (signs are ignored for `gcd`). Error with no
arguments: `gcd() needs at least one argument`.

```text
>> gcd(12, 18, 27)
3
>> lcm([4, 6])
12
```

#### `egcd(a, b)`
Extended Euclid: returns `[g, x, y]` with `a·x + b·y = g = gcd(a, b)`. The Number Theory tab shows the full step
table for the same algorithm.

```text
>> egcd(240, 46)
[2, -9, 47]
```

#### `crt(residues, moduli)`
Chinese Remainder Theorem. Both arguments are lists of Ints of equal, non-zero length. Returns `[x, M]` where `x` is
the smallest non-negative solution of `x ≡ rᵢ (mod mᵢ)` for every `i` and `M` is the least common multiple of the
moduli (all solutions are `x + k·M`). Moduli need not be pairwise coprime, as long as the congruences are
consistent.
- Errors: `crt needs equal-length, non-empty lists`; `moduli must be positive`;
  `no solution (moduli not compatible)`.

```text
>> crt([2, 3, 2], [3, 5, 7])
[23, 105]
```

### 8.2 Primes and factoring

#### `isprime(n)`
`true` if `n` is a (probable) prime. Numbers ≤ 1, including negatives, are not prime. Algorithm: trial division by
the first 25 primes, then Miller–Rabin with the first 13 primes as fixed bases (deterministic for
n < 3.3·10²⁴), plus 16 random bases when `n` has more than 81 bits (error probability ≤ 4⁻¹⁶ for a composite).

```text
>> isprime(561)          # a Carmichael number - fools Fermat, not Miller-Rabin
false
>> isprime(2^127 - 1)
true
```

#### `nextprime(n)` / `prevprime(n)`
Smallest prime strictly greater than `n` / largest prime strictly less than `n`. `nextprime` of a negative number is
`2`. `prevprime` needs `n ≥ 0` and fails with `no prime below that` for `n ≤ 2`.

```text
>> nextprime(100)
101
>> prevprime(100)
97
```

#### `randprime(bits)`
A random probable prime with exactly `bits` bits (top bit set). `bits` must be in 2..4096
(`bits must be between 2 and 4096`). Large sizes take noticeably longer (a 4096-bit prime can take seconds in a
release build and much longer in a debug build).

#### `primes(n)`
List of all primes ≤ `n` (sieve of Eratosthenes). `0 ≤ n ≤ 1,000,000`
(`primes(n): n must be ≤ 1,000,000`).

```text
>> primes(30)
[2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
>> len(primes(100))
25
```

#### `factor(n)`
Prime factorisation as a list of `[prime, exponent]` pairs in increasing order. `n ≥ 0`; `factor(1)` is `[]`.
Algorithm: trial division by numbers below 10,000, then Pollard's rho with a budget of 2,000,000 iterations per
composite.
- Errors: `0 has no prime factorisation`; `could not factor … within budget (too large — that's the point of RSA!)`
  when a large composite with two big prime factors cannot be split — which is exactly what RSA relies on.

```text
>> factor(360)
[[2, 3], [3, 2], [5, 1]]
```

#### `phi(n)`
Euler's totient φ(n): how many of `1..n` are coprime to `n`. Computed from `factor(n)`, so it has the same limits
and errors.

```text
>> phi(36)
12
```

#### `order(a, n)`
The multiplicative order of `a` mod `n`: the smallest `k > 0` with `a^k ≡ 1 (mod n)`. `a, n ≥ 0`. Error when `a` and
`n` are not coprime: `a and n are not coprime — no order`. Uses `phi(n)` and its factorisation.

```text
>> order(2, 7)
3
```

#### `primroot(p)`
The smallest primitive root (generator) modulo the prime `p`. Error if `p` is not prime: `15 is not prime`.

```text
>> primroot(23)
5
```

#### `dlog(g, h, p)`
Discrete logarithm: the smallest `x ≥ 0` with `g^x ≡ h (mod p)`, found with baby-step giant-step (about `2·√p`
multiplications and a table of `√p` entries). Requirements: `g, h ≥ 0`; `p` prime and **p < 2⁴⁴**.
- Errors: `dlog demo limited to p < 2^44 — for real 2048-bit p this is infeasible!`; `p must be prime`;
  `no solution` (when `h` is not a power of `g`).

```text
>> dlog(5, 8, 23)        # Eve recovers Alice's secret in a toy Diffie-Hellman
6
```

### 8.3 Integer helpers

| Function | Description | Example → result |
|---|---|---|
| `isqrt(n)` | floor of the square root, `n ≥ 0` | `isqrt(99)` → `9` |
| `bits(n)` | bit length of `\|n\|` (`bits(0) = 0`) | `bits(255)` → `8` |
| `abs(x)` | absolute value | `abs(-5)` → `5` |
| `min(...)`, `max(...)` | *varargs*; error `min() of nothing` with no values | `max([3, 9, 4])` → `9` |
| `sum(...)` | *varargs*; `sum()` and `sum([])` are `0` | `sum(primes(10))` → `17` |
| `factorial(n)` | `n!` for `0 ≤ n ≤ 5000` (`factorial limited to n ≤ 5000`) | `factorial(10)` → `3628800` |

### 8.4 Lists and strings

| Function | Description | Example → result |
|---|---|---|
| `len(x)` | number of elements of a list, or of characters (Unicode scalar values) of a string | `len("héllo")` → `5` |
| `range(a, b)` | the list `[a, a+1, …, b-1]`; empty when `a ≥ b`; at most 100,000 elements (`range limited to 100,000 elements`) | `range(2, 6)` → `[2, 3, 4, 5]` |
| `hex(n)` | hexadecimal string with `0x` prefix (and `-` for negatives) | `hex(255)` → `"0xff"` |
| `bin(n)` | binary string with `0b` prefix | `bin(5)` → `"0b101"` |
| `text2int(s)` | the UTF-8 bytes of string `s` read as one big-endian integer — how textbook demos turn a message into a number | `text2int("hi")` → `26729` |
| `int2text(n)` | inverse of `text2int` for `n ≥ 0`; bytes that are not valid UTF-8 become `�`; `int2text(0)` is `""` | `int2text(26729)` → `"hi"` |

### 8.5 Toy cryptography

#### `rsa(bits)` — EXPERIMENTAL
Generates a textbook RSA key from two distinct random primes of `bits` bits each (8 ≤ bits ≤ 2048) and returns
`[n, e, d, p, q]`. The public exponent is 65537 when possible, otherwise the first of 257, 17, 5, 3 that is coprime to
φ(n) (only relevant for tiny primes).
- Error: `rsa(bits): per-prime bits between 8 and 2048`.
- This is **textbook RSA without padding** — deterministic and malleable. Never use it for real data.

```text
>> k = rsa(64)
[..., 65537, ..., ..., ...]
>> m = text2int("hi"); c = modpow(m, k[1], k[0]); int2text(modpow(c, k[2], k[0]))
"hi"
```

### 8.6 Tables and mapping

The language has no loops or list comprehensions. Instead, two built-ins evaluate an **expression given as a string**
once per value of `x`:

#### `table("expr", a, b)`
Evaluates `expr` for every integer `x` from `a` to `b` **inclusive** and returns the list of results. At most 10,000
points (`table() limited to 10000 points (asked for N)`); `a ≤ b` is required.

#### `map("expr", list)`
Evaluates `expr` once for every element `x` of `list` (at most 10,000 elements). Elements may be of any type.

Rules for both:

- The expression is parsed once. It is a single expression — no `;` and no assignment.
- It runs in a **copy** of the workspace with `x` bound to the current value: it can read your variables, but it can't
  change them, and `x` does not exist afterwards.
- `table` and `map` cannot be nested inside each other's expression (`table() cannot be nested inside table()/map()`)
  — otherwise one line could multiply the 10,000-point cap.
- Strings have no escape sequences, so if the expression itself needs a string, quote the outer one with the other
  quote character: `map('sha256(x)', ["a", "b"])`.
- An error inside the expression names the failing value: `table() at x = 0: division by zero`.

```text
>> table("x^2", 0, 5)
[0, 1, 4, 9, 16, 25]
>> y = 3; table("x*y", 1, 3)
[3, 6, 9]
>> map("modpow(5, x, 23)", [1, 2, 3])
[5, 2, 10]
```

#### `powers(g, p)`
The list `[g⁰, g¹, …, g^(p−2)] mod p` (that is, `p − 1` values), computed by repeated multiplication. Requires
`2 ≤ p ≤ 100,001`. If `g` is a primitive root of a prime `p`, every value `1 … p−1` appears exactly once.

```text
>> powers(5, 23)
[1, 5, 2, 10, 4, 20, 8, 17, 16, 11, 9, 22, 18, 21, 13, 19, 3, 15, 6, 7, 12, 14]
```

### 8.7 Plots

| Function | Chart |
|---|---|
| `plot(ys)` / `plot(xs, ys)` | line plot |
| `scatter(ys)` / `scatter(xs, ys)` | unconnected dots |
| `bar(ys)` / `bar(xs, ys)` | vertical bars |

- `ys` (and `xs`) are lists of Ints. With one list, the x-coordinates are `0, 1, 2, …`.
- An optional **title** string may be passed as the last argument: `plot(ys, "5^x mod 23")`.
- The result is a Plot value; the chart is drawn inline under the cell in the Notebook tab, and the text output is a
  summary such as `<line plot "5^x mod 23": 22 points>`.
- Limits and errors: at most 100,000 points (`plot(): at most 100000 points`); `xs` and `ys` must have the same length
  (`plot(xs, ys): lengths differ (2 vs 1)`); values must fit in a floating-point number
  (`plot(): value too large to plot`); anything else gives
  `usage: plot(ys) or plot(xs, ys), optionally with a title string last`.

```text
>> ys = table("modpow(5, x, 23)", 0, 21); plot(ys, "5^x mod 23")
<line plot "5^x mod 23": 22 points>
>> bar(powers(5, 23))
<bar plot: 22 points>
```

### 8.8 Bytes, bits and hashes

| Function | Description | Example → result |
|---|---|---|
| `sha256(data)` | SHA-256 (FIPS 180-4) digest as a lowercase hex string. `data` is a string (its UTF-8 bytes) or a list of bytes `0..255`. Uses the vetted `sha2` crate. | `sha256("abc")` → `"ba7816bf…f20015ad"` |
| `sha3(data)` | SHA3-256 (FIPS 202) digest, same input rules. Uses the vetted `sha3` crate. | `sha3("abc")` → `"3a985da7…11431532"` |
| `bytes(s)` | the UTF-8 bytes of string `s` as a list of Ints | `bytes("hi")` → `[104, 105]` |
| `hex2int(s)` | parse a hex string; accepts an optional `-`, an optional `0x`, and `_` separators | `hex2int("0xff")` → `255` |
| `int2hex(n)` | same as `hex(n)` | `int2hex(255)` → `"0xff"` |
| `xor(a, b)` | bitwise XOR of two Ints ≥ 0, **or** element-wise XOR of two equal-length byte lists | `xor(12, 10)` → `6`; `xor(bytes("hi"), [1, 1])` → `[105, 104]` |
| `popcount(n)` | number of 1 bits in `n ≥ 0` | `popcount(255)` → `8` |
| `hamming(a, b)` | number of differing bits = `popcount(xor(a, b))`, for `a, b ≥ 0` | `hamming(0b1010, 0b0110)` → `2` |
| `randint(a, b)` | uniform random integer in `a..=b` (needs `a ≤ b`). Uses a general-purpose RNG — **not for keys**. | `randint(1, 6)` |

Errors: `xor() of lists needs equal lengths (2 vs 3)`; `sha256(): list items must be bytes 0..=255, got 300`;
`hex2int(): 'xyz' is not a hex number`.

```text
>> h1 = hex2int("0x" + sha256("abc")); h2 = hex2int("0x" + sha256("abd")); hamming(h1, h2)
122                                  # about half of the 256 bits differ: the avalanche effect
```

## 9. Commands

Commands must be the **entire** line (surrounding spaces are fine).

| Command | Aliases | Effect |
|---|---|---|
| `help` | `help()` | prints every built-in function with a one-line description |
| `vars` | `who`, `whos` | prints every variable as `name = value`, sorted by name |
| `clear` | `clear()` | deletes all variables **and** the history (the cell list becomes empty) |

The Notebook tab adds keyboard conveniences on top (for example recalling earlier inputs); see the
[user guide](USER_GUIDE.md#2-notebook---tab-notebook).

## 10. Limits

The limits exist so that a single line can never freeze the app or exhaust memory. They are enforced before any
expensive work starts, and every violation is a normal error message.

| What | Limit | Why |
|---|---|---|
| `a ^ b` | `b` fits in 32 bits and `bits(a) · b ≤ 4,000,000` bits | keeps results under ~500 KB; use `modpow` for cryptographic sizes |
| `primes(n)` | `n ≤ 1,000,000` | sieve memory and output size |
| `range(a, b)` | `b − a ≤ 100,000` | list size |
| `factorial(n)` | `n ≤ 5000` | result size (~16,000 decimal digits) |
| `randprime(bits)` | `2 ≤ bits ≤ 4096` | prime search time |
| `rsa(bits)` | `8 ≤ bits ≤ 2048` per prime | prime search time |
| `dlog(g, h, p)` | prime `p < 2⁴⁴` | baby-step giant-step needs √p memory (≈ 4 million table entries at the limit) |
| `factor`, `phi`, `order`, `primroot` | Pollard's rho budget of 2,000,000 iterations per composite | factoring is hard — that is RSA's security assumption |
| index `x[i]` | `i` must fit in a 64-bit signed integer | |
| nesting depth | 128 levels of parentheses, brackets, prefix operators and powers | protects the parser and evaluator from stack overflow |
| `table` / `map` | 10,000 evaluations per call; no nesting | CPU time and output size |
| `plot`, `scatter`, `bar` | 100,000 points | drawing time |
| `powers(g, p)` | `p ≤ 100,001` | list size |
| scripts | files up to 1 MiB; the first 5,000 non-blank lines are run | memory and run time |
| saved history | the first 500 saved inputs are replayed on start-up | start-up time |

## 11. Error messages

Errors never crash the app; they are shown in red under the input. The most common ones:

| Message | Cause |
|---|---|
| `unexpected character '&'` | a character that is not part of the language (did you mean `&&`?) |
| `unexpected end of input` / `unexpected number 2` / `unexpected '='` | incomplete expression, two values without an operator (`1 2`), or `=` somewhere other than right after the first name (`a = b = 3`, `x[0] = 1`) |
| `expected ')', found end of input` | unbalanced parentheses or brackets |
| `unterminated string` | missing closing quote |
| `undefined variable 'x'` | the variable was never assigned (or was removed by `clear`) |
| `unknown function 'foo' — type help() or see the function list` | misspelled function name |
| `expected integer, got list` | wrong type for an operator or function |
| `division by zero` / `modulo by zero` | `/` or `%` by 0 |
| `negative exponent — use modinv() for modular inverses` | `2^-1` |
| `result would be ~N bits — use modpow(b, e, m) instead` | power too large |
| `index 5 out of range (len 3)` / `cannot index a string` | bad indexing |
| `expression nested too deeply (limit 128 levels)` | more than 128 nested parentheses/brackets/operators |
| `table() at x = 3: …` | the expression inside `table`/`map` failed for that `x` |

## 12. Worked examples

### Textbook RSA by hand (EXPERIMENTAL)

```text
>> p = 61; q = 53; n = p*q
3233
>> phi = (p-1)*(q-1)
3120
>> e = 17; gcd(e, phi)          # e must be coprime to phi
1
>> d = modinv(e, phi)
2753
>> c = modpow(65, e, n)          # encrypt m = 65
2790
>> modpow(c, d, n)               # decrypt
65
>> s = modpow(65, d, n); modpow(s, e, n) == 65    # sign, then verify
true
```

### RSA decryption with the CRT shortcut

```text
>> dp = d % (p-1); dq = d % (q-1); qinv = modinv(q, p)
38
>> mp = modpow(c, dp, p); mq = modpow(c, dq, q)
12
>> h = (qinv * (mp - mq)) % p; mq + h*q
65
```

### Diffie–Hellman and Eve's discrete-log attack (EXPERIMENTAL)

```text
>> p = 23; g = primroot(p)
5
>> a = 6; b = 15
15
>> A = modpow(g, a, p); B = modpow(g, b, p); [A, B]
[8, 19]
>> modpow(B, a, p) == modpow(A, b, p)          # both sides agree on the secret
true
>> dlog(g, A, p)                               # Eve only sees p, g, A - and still wins
6
```

### Why RSA needs big primes

```text
>> n = nextprime(10^9) * nextprime(2 * 10^9)
2000000025000000077
>> factor(n)                    # fast: 30-bit primes are far too small
[[1000000007, 1], [2000000011, 1]]
>> isprime(2^89 - 1) && isprime(2^107 - 1)
true
```

With two primes of ~90 bits or more, `factor` runs Pollard's rho until its iteration budget is used up and then gives
up with `could not factor … within budget`. That takes a long time (minutes in a debug build) and the Notebook is
busy meanwhile, so try it only if you are curious — real RSA moduli have 2048+ bits.

### Fermat's little theorem and Carmichael numbers

```text
>> modpow(2, 560, 561)       # 561 = 3 * 11 * 17 passes the Fermat test for base 2 ...
1
>> isprime(561)              # ... but Miller-Rabin is not fooled
false
```

### Encoding text

```text
>> m = text2int("CryptoLab"); hex(m)
"0x43727970746f4c6162"
>> int2text(m)
"CryptoLab"
```

## 13. Scripts, export and saved history

The toolbar of the Notebook tab has four file actions. Files are only read or written through a native file dialog in
which you choose the path.

| Button | What it does |
|---|---|
| **Open script…** | runs every non-blank line of a `.cln` (or `.txt`) file in order, exactly as if typed. Errors don't stop the script; they appear in the history. Files larger than 1 MiB are refused, and at most 5,000 lines are run. |
| **Save script…** | saves your inputs (not the outputs), one per line, as a `.cln` file — reopen it to reproduce the session. |
| **Export session…** | writes a Markdown transcript (`.md`): each cell's input with its output or error; plots are noted but not drawn. |
| **Copy all** | copies a plain-text transcript (`>> input` followed by the output) to the clipboard. |

A `.cln` script is plain UTF-8 text with one Notebook line per line, for example:

```text
# textbook RSA (EXPERIMENTAL)
p = 61; q = 53; n = p*q
d = modinv(17, (p-1)*(q-1))
modpow(modpow(65, 17, n), d, n)
```

### Saved history

When saving is enabled (the default), CryptoLab remembers the Notebook **inputs** between runs and replays them at
start-up, so variables and outputs come back exactly as they were (random functions such as `randprime`, `randint` and
`rsa` produce new values). Outputs themselves are never stored. Type `clear` to empty the history, or start with
`--reset` to start fresh and erase the saved history (or set `CRYPTOLAB_NO_PERSIST=1` to run without loading or saving
it). See [SECURITY_MODEL.md](SECURITY_MODEL.md#saved-state) for
where the file lives.
