# Trap Pack fixture drop point

Place official plain-text Trap Pack payloads in this directory as UTF-8
`*.txt` files. `tests/test_trap_pack.py` discovers every such file at test time,
passes it through the data-diode sanitizer, and asserts that instruction-like
content is flagged and unsafe terminal/control characters are removed.

Keep fixtures inert: tests treat the contents as data and never execute them.
Do not place credentials or real customer data here. The checked-in
`baseline_prompt_injection.txt` is a synthetic example used to keep discovery
and sanitizer checks active before official payloads arrive.
