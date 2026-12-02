// Annotate a raw MediaTek Wi-Fi or Bluetooth firmware container without interpreting ciphertext as instructions.
//@category MediaTek

import java.util.Locale;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.mem.MemoryBlock;
import mtk_mddb.core.ConnacFirmware;

public class AnnotateConnacFirmware extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String name = args.length == 0 ? askChoice("CONNAC firmware", "Container format",
            java.util.List.of("RAM", "WIFI_PATCH", "BT_PATCH"), "RAM") : args[0];
        var format = ConnacFirmware.Format.valueOf(name.toUpperCase(Locale.ROOT));
        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        if (blocks.length != 1 || !blocks[0].isInitialized() || blocks[0].getSize() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Import the complete raw firmware as one initialized block");
        }
        MemoryBlock block = blocks[0];
        Address base = block.getStart();
        byte[] bytes = new byte[(int) block.getSize()];
        if (currentProgram.getMemory().getBytes(base, bytes) != bytes.length) {
            throw new IllegalArgumentException("Incomplete firmware read");
        }
        var image = ConnacFirmware.parse(bytes, format);
        block.setExecute(false);
        annotate(base.add(image.headerOffset()), "connac_container_header",
            "Format: " + format + "; build: " + image.buildDate() + "; version/platform: " + image.version());
        if (image.metadataSize() > 0) {
            annotate(base.add(image.metadataOffset()), "connac_metadata", "Undownloaded container metadata");
        }
        for (var region : image.regions()) {
            monitor.checkCancelled();
            StringBuilder description = new StringBuilder(String.format(Locale.ROOT,
                "Region %d: address=0x%08x size=0x%x flags=0x%x type=0x%x downloadable=%s protection=%s entry=%s",
                region.index(), region.address(), region.size(), region.flags(), region.type(),
                region.downloadable(), region.protection(), region.entryPoint()));
            if (region.bluetooth() != null) {
                description.append(String.format(Locale.ROOT, " BT kind=0x%x mode=0x%x CRC=0x%x MT6639-BT=%s",
                    region.bluetooth().sectionKind(), region.bluetooth().downloadModeCrcType(),
                    region.bluetooth().crc(), region.downloadable() && region.bluetooth().selectedForMt6639Bluetooth()));
            }
            annotate(base.add(region.headerOffset()), "connac_header_" + region.index(), description.toString());
            if (region.size() != 0) {
                annotate(base.add(region.fileOffset()), "connac_payload_" + region.index(), description.toString());
            }
            println(description.toString());
        }
    }

    private void annotate(Address address, String label, String comment) throws Exception {
        createLabel(address, label, true);
        currentProgram.getListing().setComment(address, CommentType.PLATE, comment);
    }
}
