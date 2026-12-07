The MD32 SLEIGH source (md32.slaspec, md32.sinc, md32.cspec) is from
https://github.com/cyrozap/ghidra-md32 at commit
0d7b84207c09aac3375df0dd1592dc7f1bc161f9, Apache-2.0.
The processor ID and processor specification are local: the latter omits
default executable vector labels because MT6761 modem vectors are
halfword-index data. The existing instruction semantics and provisional
calling convention are retained; unsupported instructions remain unknown.
