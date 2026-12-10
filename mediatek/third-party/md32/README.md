The MD32 SLEIGH source (md32.slaspec, md32.sinc, md32.cspec) is from
https://github.com/cyrozap/ghidra-md32 at commit
0d7b84207c09aac3375df0dd1592dc7f1bc161f9, Apache-2.0.
The processor ID and processor specification are local: the latter omits
default executable vector labels because MT6761 modem vectors are
halfword-index data. The instruction model includes local recovery of paired instructions and SCQ16 scalar/vector dataflow. The calling convention remains provisional. Full-width carry/borrow chains and ordinary signed/unsigned division are implemented from independent vendor compiler evidence; see [arithmetic](ARITHMETIC.md) for precise hardware-specific limitations. This is not a complete ISA implementation.

See [decoder validation](DECODER_VALIDATION.md) for reproduction of the independent vendor decode and USIP packet-boundary checks.
