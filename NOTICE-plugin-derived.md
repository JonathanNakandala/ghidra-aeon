# Code derived from ghidra-plugin-aeon

Apache License, Version 2.0 (see `LICENSE` in this folder and http://www.apache.org/licenses/LICENSE-2.0).
Original: Copyright the ghidra-plugin-aeon authors.

| file here | original | changes |
|---|---|---|
| `data/patterns/aeon_BE_patterns.xml` | `ghidra-plugin-aeon/data/patterns/aeonR2_patterns.xml` | renamed; header comment (round 3, C07); see `data/patterns/NOTICE` |
| `src/main/java/aeon/AeonAddressAnalyzer.java` | `ghidra-plugin-aeon/src/main/java/aeon/AeonAddressAnalyzer.java` | completing-instruction match widened to the fork's bt/bn/bg.addi and .ori names; two-operand short form (base is rD) accepted; attribution header added (round 3, C08) |
