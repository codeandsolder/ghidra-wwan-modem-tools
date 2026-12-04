package iwlwifi;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Debug peripheral descriptors and PNVM SKU containers; not a physical RF topology model. */
public final class IntelWifiRadioMetadata {
    private static final long DEBUG_REGION = 0x1000008;
    private static final int REGION_HEADER = 64;
    private static final int PHY_PERIPHERY = 11;
    private static final int SKU = 64;

    public record DebugRegion(IntelWifiFirmware.Tlv tlv, long version, long domain, long id,
                              int type, int subtype, int subtypeVersion, String name,
                              List<Long> config, List<Long> addressWords) {
        public DebugRegion {
            config = List.copyOf(config);
            addressWords = List.copyOf(addressWords);
        }

        public boolean phyPeriphery() {
            return type == PHY_PERIPHERY;
        }

        /** Only PHY peripheral descriptors have this interpretation here. */
        public List<Long> phyRegisterAddresses() {
            if (!phyPeriphery()) {
                throw new IllegalStateException("Not a PHY peripheral descriptor");
            }
            return addressWords.stream().map(address -> {
                long translated = address + config.get(1);
                require(translated <= 0xffffffffL, "PHY register address wraps");
                return translated;
            }).toList();
        }
    }

    public record HardwareType(int macType, int rfType) {}

    public record PnvmSku(IntelWifiFirmware.Tlv tlv, List<Long> skuId,
                          List<HardwareType> hardwareTypes, List<Long> versions,
                          List<IntelWifiFirmware.Tlv> records) {
        public PnvmSku {
            skuId = List.copyOf(skuId);
            hardwareTypes = List.copyOf(hardwareTypes);
            versions = List.copyOf(versions);
            records = List.copyOf(records);
        }
    }

    public record PnvmPackage(List<IntelWifiFirmware.Tlv> tlvs, List<PnvmSku> skus) {
        public PnvmPackage {
            tlvs = List.copyOf(tlvs);
            skus = List.copyOf(skus);
        }
    }

    public record Metadata(List<DebugRegion> regions, List<PnvmPackage> embeddedPnvm) {
        public Metadata {
            regions = List.copyOf(regions);
            embeddedPnvm = List.copyOf(embeddedPnvm);
        }
    }

    private IntelWifiRadioMetadata() {}

    public static Metadata parse(byte[] bytes) {
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        List<DebugRegion> regions = new ArrayList<>();
        List<PnvmPackage> packages = new ArrayList<>();
        for (var tlv : IntelWifiFirmware.parse(bytes).tlvs()) {
            if (tlv.type() == DEBUG_REGION) {
                regions.add(parseRegion(bytes, buffer, tlv));
            } else if (tlv.type() == 74) {
                packages.add(parsePnvm(buffer, tlv.payloadOffset(), tlv.size()));
            }
        }
        return new Metadata(regions, packages);
    }

    private static DebugRegion parseRegion(byte[] bytes, ByteBuffer buffer, IntelWifiFirmware.Tlv tlv) {
        int p = tlv.payloadOffset();
        require(tlv.size() >= REGION_HEADER && tlv.size() % 4 == 0, "Invalid debug region size");
        int end = p + 16;
        while (end < p + 48 && bytes[end] != 0) {
            end++;
        }
        String name = new String(bytes, p + 16, end - p - 16, StandardCharsets.US_ASCII);
        return new DebugRegion(tlv, u32(buffer, p), u32(buffer, p + 4), u32(buffer, p + 8),
            Byte.toUnsignedInt(bytes[p + 12]), Byte.toUnsignedInt(bytes[p + 13]),
            Byte.toUnsignedInt(bytes[p + 14]), name, words(buffer, p + 48, p + 64),
            words(buffer, p + 64, p + tlv.size()));
    }

    public static PnvmPackage parsePnvm(byte[] bytes) {
        return parsePnvm(ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN), 0, bytes.length);
    }

    private static PnvmPackage parsePnvm(ByteBuffer buffer, int start, int size) {
        int end = start + size;
        List<IntelWifiFirmware.Tlv> tlvs = new ArrayList<>();
        int offset = start;
        while (offset < end) {
            require(end - offset >= 8, "Truncated PNVM TLV header");
            long type = u32(buffer, offset);
            long length = u32(buffer, offset + 4);
            int payload = offset + 8;
            long padded = (length + 3) & ~3L;
            require(padded <= end - payload, "Truncated PNVM TLV payload or padding");
            tlvs.add(new IntelWifiFirmware.Tlv(type, offset, payload, (int) length));
            offset = payload + (int) padded;
        }
        List<PnvmSku> skus = new ArrayList<>();
        int index = 0;
        while (index < tlvs.size()) {
            var tlv = tlvs.get(index);
            if (tlv.type() != SKU) {
                index++;
                continue;
            }
            int next = index + 1;
            while (next < tlvs.size() && tlvs.get(next).type() != SKU) {
                next++;
            }
            skus.add(parseSku(buffer, tlv, tlvs.subList(index + 1, next)));
            index = next;
        }
        return new PnvmPackage(tlvs, skus);
    }

    private static PnvmSku parseSku(ByteBuffer buffer, IntelWifiFirmware.Tlv sku,
                                    List<IntelWifiFirmware.Tlv> records) {
        require(sku.size() == 12, "Invalid PNVM SKU ID size");
        List<HardwareType> hardware = new ArrayList<>();
        List<Long> versions = new ArrayList<>();
        for (var record : records) {
            int p = record.payloadOffset();
            if (record.type() == 58) {
                require(record.size() >= 4, "Truncated PNVM hardware type");
                hardware.add(new HardwareType(Short.toUnsignedInt(buffer.getShort(p)),
                    Short.toUnsignedInt(buffer.getShort(p + 2))));
            } else if (record.type() == 62) {
                require(record.size() >= 4, "Truncated PNVM version");
                versions.add(u32(buffer, p));
            }
        }
        return new PnvmSku(sku, words(buffer, sku.payloadOffset(), sku.payloadOffset() + 12),
            hardware, versions, records);
    }

    private static List<Long> words(ByteBuffer buffer, int start, int end) {
        List<Long> result = new ArrayList<>();
        for (int p = start; p < end; p += 4) {
            result.add(u32(buffer, p));
        }
        return result;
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
