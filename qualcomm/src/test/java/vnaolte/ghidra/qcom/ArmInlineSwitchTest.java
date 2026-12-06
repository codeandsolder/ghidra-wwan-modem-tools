package vnaolte.ghidra.qcom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

final class ArmInlineSwitchTest {
    @Test
    void matchesCompleteArmHelperOnly() {
        byte[] helper = HexFormat.of().parseHex("01c05ee50c0053e10330de370c30de2783c08ee01cff2fe1");
        assertTrue(ArmInlineSwitch.isHelper(helper, 0, helper.length));
        assertFalse(ArmInlineSwitch.isHelper(helper, 0, helper.length - 1));
        helper[12] ^= 1;
        assertFalse(ArmInlineSwitch.isHelper(helper, 0, helper.length));
    }

    @Test
    void thumbBlxUsesAlignedPcAndSignedDisplacement() {
        assertEquals(0x77bcd8L, ArmInlineSwitch.callTarget(0x9a9c30, 0xf5d2, 0xe852).orElseThrow());
        assertEquals(0x77bcd8L, ArmInlineSwitch.callTarget(0x9a9c32, 0xf5d2, 0xe852).orElseThrow());
        assertEquals(0x1004L, ArmInlineSwitch.callTarget(0x1000, 0xf000, 0xe800).orElseThrow());
        assertFalse(ArmInlineSwitch.callTarget(0x1000, 0xf000, 0xf800).isPresent());
        assertFalse(ArmInlineSwitch.callTarget(0x1000, 0xf000, 0xe801).isPresent());
    }

    @Test
    void duplicateTargetsAndDefaultArePreserved() {
        byte[] bytes = {8, 15, 5, 7, 9, 15, 15, 11, 13, 15};
        var table = ArmInlineSwitch.decode(0x9a9c34, bytes, 0, bytes.length).orElseThrow();
        assertEquals(8, table.count());
        assertEquals(0x9a9c3eL, table.targets().get(1));
        assertEquals(0x9a9c52L, table.defaultTarget());
        assertEquals(0x9a9c3eL, table.endExclusive());
        assertEquals(9, table.targets().size());
        assertEquals(List.of(0x102L), ArmInlineSwitch.decode(0x100, new byte[]{0, 1}, 0, 2).orElseThrow().targets());
    }

    @Test
    void rejectsTruncationAndOverlappingOrOverflowingTargets() {
        assertFalse(ArmInlineSwitch.decode(0x100, new byte[]{3, 5, 5}, 0, 3).isPresent());
        assertFalse(ArmInlineSwitch.decode(0x100, new byte[]{1, 1, 4}, 0, 3).isPresent());
        assertFalse(ArmInlineSwitch.decode(0xfffffffcL, new byte[]{0, 2}, 0, 2).isPresent());
    }
}
