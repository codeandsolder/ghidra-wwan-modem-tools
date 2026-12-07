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
        assertEquals(new WmtBluetoothFirmware.Region(96, 0x180, 0xf0080030L, 0xf00800b0L),
            image.emi());
        assertEquals(new WmtBluetoothFirmware.Region(0x220, 0x1e0, 0x22800, 0x22820),
            image.local());
        assertEquals(0x420, image.trailerOffset());
        assertEquals(new WmtBluetoothFirmware.DataRegion(0x400, 0x20, 0x02011000),
            image.localData());
        assertEquals(new WmtBluetoothFirmware.Initialization(0x1c0, 0x20,
            0xf0090000L, 0xf0090020L, 0x40), image.initialization().orElseThrow());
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
    void doesNotInventRelocationWhenStartupCopyLoopIsAbsent() {
        byte[] bytes = WmtBluetoothFixture.image();
        bytes[96 + 12 + 30] ^= 1;
        var image = WmtBluetoothFirmware.parse(bytes);
        assertTrue(image.initialization().isEmpty());
    }

    @Test
    void derivesLocalCodeAndDataBasesFromDescriptor() {
        byte[] bytes = WmtBluetoothFixture.image();
        var b = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        b.putInt(68, 0x23800).putInt(72, 0x02012000);
        b.order(java.nio.ByteOrder.BIG_ENDIAN).putInt(WmtBluetoothFixture.LOCAL_OFFSET, 0x46000023);
        var image = WmtBluetoothFirmware.parse(bytes);
        assertEquals(0x23800, image.local().address());
        assertEquals(0x23820, image.local().entry());
        assertEquals(0x02012000, image.localData().address());
    }

    @Test
    void infersGpAndBssFromLocalZeroFillAndIndependentAddressEvidence() {
        byte[] bytes = WmtBluetoothFixture.imageWithLocalInitialization();
        var image = WmtBluetoothFirmware.parse(bytes);
        assertEquals(new WmtBluetoothFirmware.LocalInitialization(0x02012220,
            0x02011020, 0x200), image.localInitialization().orElseThrow());
        bytes[WmtBluetoothFixture.LOCAL_OFFSET + 0x140] ^= 0x20;
        assertTrue(WmtBluetoothFirmware.parse(bytes).localInitialization().isEmpty());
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
