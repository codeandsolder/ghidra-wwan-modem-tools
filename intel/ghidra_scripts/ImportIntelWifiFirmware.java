// Annotate an Intel TLV container or map one of its separate download address spaces.
//@category Intel Wi-Fi

import java.io.ByteArrayInputStream;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.mem.MemoryBlock;
import iwlwifi.IntelWifiFirmware;
import iwlwifi.IntelWifiRadioMetadata;

public class ImportIntelWifiFirmware extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var blocks = Arrays.stream(currentProgram.getMemory().getBlocks())
            .filter(MemoryBlock::isInitialized).toList();
        if (blocks.size() != 1 || blocks.getFirst().getSize() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Import the complete uncompressed firmware as one raw block");
        }
        MemoryBlock raw = blocks.getFirst();
        byte[] bytes = new byte[(int) raw.getSize()];
        if (currentProgram.getMemory().getBytes(raw.getStart(), bytes) != bytes.length) {
            throw new IllegalArgumentException("Incomplete firmware read");
        }
        String[] args = getScriptArgs();
        if (args.length > 0 && "PNVM".equals(args[0])) {
            raw.setExecute(false);
            annotatePnvm(raw.getStart(), IntelWifiRadioMetadata.parsePnvm(bytes));
            return;
        }
        var image = IntelWifiFirmware.parse(bytes);
        println("Intel Wi-Fi: " + image.description() + "; loading CPU count: " + image.loadCpuCount() + "; PC registers: " + image.pcRegisters().size());
        if (args.length == 0 || "CONTAINER".equals(args[0])) {
            annotateContainer(raw, image);
            annotateRadioMetadata(raw.getStart(), IntelWifiRadioMetadata.parse(bytes));
            return;
        }
        if (args.length < 2) {
            throw new IllegalArgumentException("Expected IMAGE_KIND REGION_KIND [executable section addresses...]");
        }
        mapSections(raw, bytes, image, args);
    }

    private void annotateContainer(MemoryBlock raw, IntelWifiFirmware.Image image) throws Exception {
        raw.setExecute(false);
        Address base = raw.getStart();
        createLabel(base, "iwl_tlv_container", true);
        currentProgram.getListing().setComment(base, CommentType.PLATE, image.description());
        Map<Integer, IntelWifiFirmware.Section> sections = new HashMap<>();
        for (var section : image.sections()) {
            sections.put(section.tlv().headerOffset(), section);
        }
        for (var tlv : image.tlvs()) {
            monitor.checkCancelled();
            Address address = base.add(tlv.headerOffset());
            var section = sections.get(tlv.headerOffset());
            String description = String.format(Locale.ROOT, "TLV type=0x%x size=0x%x", tlv.type(), tlv.size());
            if (section != null) {
                description = String.format(Locale.ROOT, "%s; %s %s download=0x%08x data=0x%x",
                    description, section.image(), section.region(), section.address(), section.size());
            }
            createLabel(address, "iwl_tlv_" + tlv.headerOffset(), true);
            currentProgram.getListing().setComment(address, CommentType.PLATE, description);
        }
        for (var pc : image.pcRegisters()) {
            monitor.checkCancelled();
            Address address = base.add(pc.fileOffset());
            createLabel(address, "iwl_pc_" + pc.fileOffset(), true);
            currentProgram.getListing().setComment(address, CommentType.PLATE,
                String.format(Locale.ROOT, "%s: debug PC register 0x%08x", pc.name(), pc.registerAddress()));
        }
        println("Annotated " + image.tlvs().size() + " TLVs and " + image.pcRegisters().size() + " PC registers");
    }

    private void annotateRadioMetadata(Address base, IntelWifiRadioMetadata.Metadata metadata) throws Exception {
        for (var region : metadata.regions()) {
            monitor.checkCancelled();
            Address address = base.add(region.tlv().payloadOffset());
            createLabel(address, "iwl_debug_region_" + region.tlv().headerOffset(), true);
            String description = String.format(Locale.ROOT, "%s; type=%d; domain=0x%x; version=%d; config=%s",
                region.name(), region.type(), region.domain(), region.version(), region.config());
            if (region.phyPeriphery()) {
                description = String.format(Locale.ROOT, "%s; PHY offset=0x%x; register entries=%d",
                    description, region.config().get(1), region.phyRegisterAddresses().size());
            }
            currentProgram.getListing().setComment(address, CommentType.PLATE, description);
        }
        for (var pnvm : metadata.embeddedPnvm()) {
            annotatePnvm(base, pnvm);
        }
        println("Annotated " + metadata.regions().size() + " debug regions");
    }

    private void annotatePnvm(Address base, IntelWifiRadioMetadata.PnvmPackage pnvm) throws Exception {
        for (var tlv : pnvm.tlvs()) {
            monitor.checkCancelled();
            Address address = base.add(tlv.headerOffset());
            createLabel(address, "iwl_pnvm_tlv_" + tlv.headerOffset(), true);
            currentProgram.getListing().setComment(address, CommentType.PLATE,
                String.format(Locale.ROOT, "PNVM TLV type=%d; size=0x%x", tlv.type(), tlv.size()));
        }
        for (var sku : pnvm.skus()) {
            monitor.checkCancelled();
            currentProgram.getListing().setComment(base.add(sku.tlv().payloadOffset()), CommentType.PLATE,
                String.format(Locale.ROOT, "PNVM SKU %s; hardware=%s; versions=%s",
                    sku.skuId(), sku.hardwareTypes(), sku.versions()));
        }
        println("Annotated PNVM: " + pnvm.skus().size() + " SKU groups; " + pnvm.tlvs().size() + " TLVs");
    }

    private void mapSections(MemoryBlock raw, byte[] bytes, IntelWifiFirmware.Image image, String... args)
            throws Exception {
        var imageKind = IntelWifiFirmware.ImageKind.valueOf(args[0]);
        var regionKind = IntelWifiFirmware.RegionKind.valueOf(args[1]);
        var selected = image.sections().stream()
            .filter(section -> section.image() == imageKind && section.region() == regionKind && section.size() > 0)
            .sorted(Comparator.comparingLong(IntelWifiFirmware.Section::address))
            .toList();
        if (selected.isEmpty() || regionKind == IntelWifiFirmware.RegionKind.CPU_SEPARATOR
                || regionKind == IntelWifiFirmware.RegionKind.PAGING_SEPARATOR) {
            throw new IllegalArgumentException("No mappable sections for selected image/region");
        }
        var executable = Arrays.stream(args).skip(2).map(Long::decode).toList();
        if (regionKind == IntelWifiFirmware.RegionKind.PAGING && !executable.isEmpty()) {
            throw new IllegalArgumentException("Paging download offsets are not established virtual addresses");
        }
        for (long address : executable) {
            if (selected.stream().noneMatch(section -> section.address() == address)) {
                throw new IllegalArgumentException("Unknown executable section address: " + address);
            }
        }
        long previousEnd = 0;
        for (var section : selected) {
            if (section.address() < previousEnd) {
                throw new IllegalArgumentException("Overlapping download sections; cannot map a single address space");
            }
            previousEnd = section.address() + section.size();
        }
        currentProgram.getMemory().removeBlock(raw, monitor);
        for (var section : selected) {
            monitor.checkCancelled();
            Address address = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(section.address());
            String name = String.format(Locale.ROOT, "iwl_%08x", section.address());
            var block = currentProgram.getMemory().createInitializedBlock(name, address,
                new ByteArrayInputStream(bytes, section.dataOffset(), section.size()), section.size(), monitor, false);
            block.setRead(true);
            block.setWrite(true);
            block.setExecute(executable.contains(section.address()));
            currentProgram.getListing().setComment(address, CommentType.PLATE,
                String.format(Locale.ROOT, "%s %s, TLV offset 0x%x; download address, mapping not verified",
                    imageKind, regionKind, section.tlv().headerOffset()));
        }
        println("Mapped " + selected.size() + " sections in " + imageKind + " " + regionKind);
    }
}
