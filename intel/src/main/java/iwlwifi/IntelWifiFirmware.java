package iwlwifi;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** Bounded parser for Intel's TLV-style Wi-Fi microcode container (Linux iwlwifi fw/file.h). */
public final class IntelWifiFirmware {
    private static final int HEADER_SIZE = 88;
    private static final int TLV_HEADER_SIZE = 8;
    private static final long MAGIC = 0x0a4c5749L;
    private static final long CPU_SEPARATOR = 0xffffccccL;
    private static final long PAGING_SEPARATOR = 0xaaaabbbbL;
    private static final int PC_NAME_SIZE = 32;
    private static final int PC_RECORD_SIZE = PC_NAME_SIZE + Integer.BYTES;

    public enum ImageKind { RUNTIME, INIT, WOWLAN, SNIFFER }
    public enum RegionKind { CPU1, CPU2, PAGING, CPU_SEPARATOR, PAGING_SEPARATOR }

    /** Includes unknown TLVs so no container data is silently discarded. */
    public record Tlv(long type, int headerOffset, int payloadOffset, int size) {}

    /** A section address is a firmware download address, not necessarily a CPU virtual address. */
    public record Section(Tlv tlv, ImageKind image, RegionKind region, long address,
                          int dataOffset, int size) {}

    /** A named debug PC register; the address is not a code entry point. */
    public record PcRegister(int fileOffset, String name, long registerAddress) {}

    public record Image(String description, long version, long build, long loadCpuCount,
                        List<Tlv> tlvs, List<Section> sections, List<PcRegister> pcRegisters) {
        public Image {
            tlvs = List.copyOf(tlvs);
            sections = List.copyOf(sections);
            pcRegisters = List.copyOf(pcRegisters);
        }
    }

    private IntelWifiFirmware() {}

    public static Image parse(byte[] bytes) {
        require(bytes.length >= HEADER_SIZE, "Truncated Intel firmware header");
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        require(u32(buffer, 0) == 0 && u32(buffer, 4) == MAGIC, "Not an Intel TLV firmware");
        String description = ascii(bytes, 8, 64);
        List<Tlv> tlvs = new ArrayList<>();
        List<Section> sections = new ArrayList<>();
        List<PcRegister> pcRegisters = new ArrayList<>();
        Map<ImageKind, RegionKind> regions = new EnumMap<>(ImageKind.class);
        long cpuCount = 0;
        int offset = HEADER_SIZE;
        while (offset < bytes.length) {
            require(bytes.length - offset >= TLV_HEADER_SIZE, "Truncated TLV header");
            long type = u32(buffer, offset);
            long length = u32(buffer, offset + 4);
            int payload = offset + TLV_HEADER_SIZE;
            long paddedLength = (length + 3) & ~3L;
            require(paddedLength <= bytes.length - payload, "Truncated TLV payload or padding");
            Tlv tlv = new Tlv(type, offset, payload, (int) length);
            tlvs.add(tlv);
            if (type == 27) {
                require(length == 4, "Invalid CPU-count TLV");
                cpuCount = u32(buffer, payload);
            } else if (type == 68) {
                parsePcRegisters(bytes, buffer, tlv, pcRegisters);
            }
            ImageKind image = imageKind(type);
            if (image != null) {
                sections.add(parseSection(buffer, tlv, image, regions));
            }
            offset = payload + (int) paddedLength;
        }
        return new Image(description, u32(buffer, 72), u32(buffer, 76), cpuCount, tlvs, sections, pcRegisters);
    }

    private static void parsePcRegisters(byte[] bytes, ByteBuffer buffer, Tlv tlv,
                                         List<PcRegister> registers) {
        require(tlv.size() >= PC_RECORD_SIZE, "Truncated current-PC TLV");
        for (int i = 0; i < tlv.size() / PC_RECORD_SIZE; i++) {
            int offset = tlv.payloadOffset() + i * PC_RECORD_SIZE;
            registers.add(new PcRegister(offset, ascii(bytes, offset, PC_NAME_SIZE),
                u32(buffer, offset + PC_NAME_SIZE)));
        }
    }

    private static String ascii(byte[] bytes, int offset, int size) {
        int end = offset;
        while (end < offset + size && bytes[end] != 0) {
            end++;
        }
        return new String(bytes, offset, end - offset, StandardCharsets.US_ASCII);
    }

    private static Section parseSection(ByteBuffer buffer, Tlv tlv, ImageKind image,
                                        Map<ImageKind, RegionKind> regions) {
        require(tlv.size() >= 4, "Truncated addressed section");
        long address = u32(buffer, tlv.payloadOffset());
        int size = tlv.size() - 4;
        RegionKind region = regions.getOrDefault(image, RegionKind.CPU1);
        if (address == CPU_SEPARATOR) {
            region = RegionKind.CPU_SEPARATOR;
            regions.put(image, RegionKind.CPU2);
        } else if (address == PAGING_SEPARATOR) {
            region = RegionKind.PAGING_SEPARATOR;
            regions.put(image, RegionKind.PAGING);
        } else {
            require(size <= 0x1_0000_0000L - address, "Section address range wraps");
        }
        return new Section(tlv, image, region, address, tlv.payloadOffset() + 4, size);
    }

    private static ImageKind imageKind(long type) {
        if (type == 19 || type == 24) {
            return ImageKind.RUNTIME;
        }
        if (type == 20 || type == 25) {
            return ImageKind.INIT;
        }
        if (type == 21 || type == 26) {
            return ImageKind.WOWLAN;
        }
        return type == 34 ? ImageKind.SNIFFER : null;
    }

    private static long u32(ByteBuffer buffer, int offset) {
        return Integer.toUnsignedLong(buffer.getInt(offset));
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }
}
