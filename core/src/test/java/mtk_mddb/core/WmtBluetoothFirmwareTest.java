package mtk_mddb.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class WmtBluetoothFirmwareTest {
    @Test
    void mapsIndependentNds32RegionsAndSkipsPadding() {
        var image = WmtBluetoothFirmware.parse(WmtBluetoothFixture.image());
        assertEquals(new WmtBluetoothFirmware.Region(96, 0x100, 0xf0080000L, 0xf0080020L),
            image.emi());
        assertEquals(new WmtBluetoothFirmware.Region(0x1a0, 0x200, 0x28000, 0x28020),
            image.local());
        assertEquals(0x3a0, image.trailerOffset());
        assertEquals("20200407161308", image.buildDate());
    }

    @Test
    void decodesEmbeddedDictionaryIncludingDuplicateIdsAndTrailingByte() throws IOException {
        byte[] bytes = WmtBluetoothFixture.image();
        var rows = WmtBluetoothFirmware.diagnostics(bytes, WmtBluetoothFirmware.parse(bytes));
        assertEquals(13, rows.size());
        assertEquals(List.of(
            new WmtBluetoothFirmware.Diagnostic(0x6100, "TEST_EVENT_0", "HAL", "BT", "INFO"),
            new WmtBluetoothFirmware.Diagnostic(0x6100, "ALTERNATE_EVENT", "HAL", "BLE", "TRACE")),
            rows.stream().filter(r -> r.id() == 0x6100).toList());
        assertEquals("TEST_EVENT_11", rows.get(11).name());
    }

    @Test
    void acceptsBuildTrailerWithoutDictionary() throws IOException {
        byte[] bytes = Arrays.copyOf(WmtBluetoothFixture.image(), WmtBluetoothFixture.TRAILER + 0x80);
        assertTrue(WmtBluetoothFirmware.diagnostics(bytes, WmtBluetoothFirmware.parse(bytes)).isEmpty());
    }

    @Test
    void rejectsNonpaddingDataAndInvalidEntry() {
        byte[] bytes = WmtBluetoothFixture.image();
        bytes[96 + WmtBluetoothFixture.EMI_SIZE] = 0;
        assertThrows(IllegalArgumentException.class, () -> WmtBluetoothFirmware.parse(bytes));
        byte[] badEntry = WmtBluetoothFixture.image();
        badEntry[WmtBluetoothFixture.LOCAL_OFFSET + 7] = 1;
        assertThrows(IllegalArgumentException.class, () -> WmtBluetoothFirmware.parse(badEntry));
    }

    @Test
    void rejectsWrongDescriptorAndTruncatedRegions() {
        byte[] bytes = WmtBluetoothFixture.image();
        bytes[56] = 1;
        assertThrows(IllegalArgumentException.class, () -> WmtBluetoothFirmware.parse(bytes));
        assertThrows(IllegalArgumentException.class, () -> WmtBluetoothFirmware.parse(
            Arrays.copyOf(WmtBluetoothFixture.image(), WmtBluetoothFixture.TRAILER - 1)));
    }

    @Test
    void rejectsCorruptedDictionaryRatherThanSilentlyUsingPartialRecords() {
        byte[] bytes = WmtBluetoothFixture.image();
        var image = WmtBluetoothFirmware.parse(bytes);
        bytes[image.dictionaryOffset() + 40] ^= 0x40;
        assertThrows(IOException.class, () -> WmtBluetoothFirmware.diagnostics(bytes, image));
    }
}
