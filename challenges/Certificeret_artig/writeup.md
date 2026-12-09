# Certificeret artig

- **ID:** 47
- **Category:** Kom godt i gang (static 35 points) (tag reversing)
- **Type:** reversing (Python bytecode)
- **Files:** `raw/rev_certificeret-artig.zip` → `work/rev_certificeret-artig/artighedstest.py`, `__pycache__/artighedstest.cpython-314.pyc`
- **Flag:** `NC3{jeg_har_aldrig_snydt}`

## Approach

The attachment is a Python 3.14 `.pyc`. The source disassembles cleanly, and the
checker is three independent gates on `NC3{...}` with four `_`-separated parts:

```python
if parts[0] != "jeg" or parts[1] != "har": return False   # "jeg_har_..."
if parts[2][::-1] != "girdla":              return False   # "aldrig"
encoded = [ord(c) ^ 0x5A for c in parts[3]]
if encoded != [41, 52, 35, 62, 46]:         return False   # "snydt"
```

The last gate is a single-byte XOR. Undo it by XOR-ing the target list with the
same key:

```
python3 -c "print(''.join(chr(c ^ 0x5A) for c in [41,52,35,62,46]))"   # snydt
./bin/ctf submit 47 'NC3{jeg_har_aldrig_snydt}'
```

## Notes

Byte order matters in the last part: the code list decodes to `snydt`, not
`sndyt`, so verify by running the decode rather than eyeballing the numbers. The
`[2/3]` gate is written reversed (`parts[2][::-1] == "girdla"`), which reads as
`aldrig` once un-reversed. No instance is needed; the checker runs locally.
