# Ref patterns {#format-extensions-ref-patterns}

Ostrya selects refs by name with two grammars. The two grammars share the part
grammar:

- A pattern of a client group names the refs of an allow item or a deny item
  ("Access modes and patterns" of `ostrya-config(1)`). This pattern is one
  pattern of the part grammar, with no remote part and no negative form. An item
  of a client group names its collection with `@ID:` before the pattern. Thus
  the pattern itself has no collection part.
- A ref selector selects the refs of a ref listing. An entry of a ref selector
  takes one leading `!`.

A pattern of a rule of a one-way stream also uses the part grammar. It is one
pattern of the part grammar with an optional prefix `REMOTE:`, `*:`, or `@ID:`
([The one-way stream](one-way-stream.md)).

## The part grammar

A pattern is split at `/` into parts. Each part is one of these:

- A literal. It is a component of a ref name ([Ref name
  validation](../object-store-layout.md "Ref name validation")), and it matches
  a part of a name that is equal to it.
- `*`. It matches exactly one part of a name.
- `**`. It matches one or more parts of a name.

`*` and `**` are valid only as a whole part, so the parser refuses `b*c`, `x**`,
and `***`. A pattern is not empty and has no empty part. A pattern holds no `!`.
A name matches a pattern when the parts of the pattern, in order, cover all
parts of the name.

Examples:

- `apps/*` matches `apps/web`. It does not match `apps` or `apps/web/db`.
- `apps/**` matches `apps/web` and `apps/web/db`. It does not match `apps`.
- `apps/**/db` matches `apps/web/db` and `apps/a/b/db`. It does not match
  `apps/db`.

A match compares parts. It does not check that the name is a valid ref name. The
cost of one match is at most the number of parts of the pattern times the number
of parts of the name.

## Ref selectors

An entry of a ref selector is a pattern with an optional first character `!`. An
entry with the `!` is a negative entry, and each other entry is a positive
entry. A selector selects a name when both of these conditions are true:

- The selector has no positive entry, or a positive entry matches the name.
- No negative entry matches the name.

The order of the entries has no effect. For example, `["!a/**", "a/b"]` does not
select `a/b`. An empty list selects every name. The parser refuses an entry with
a second `!`, such as `!!a`.

A request for a ref listing has these limits:

- The request holds at most 256 entries. Positive and negative entries count
  together. The entries of the local refs and of the collection refs also count
  together ([The ref listing](ref-listing.md)). A server counts each entry of
  the request. It counts a repeated entry one time for each occurrence.
- An entry has at most 256 parts and 4096 bytes. A part is one element of the
  entry split at each `/`. The `!` of a negative entry counts as one byte and
  adds no part.

A server checks the limits of an entry before it parses the entry.
