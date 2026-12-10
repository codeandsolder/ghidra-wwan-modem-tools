// Annotate a recognized CASIC navigation firmware build with verified timing and tracking symbols.
//@category CASIC
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;

/** Specimen-specific evidence labels, deliberately gated by the full decoded image hash. */
public class AnnotateCasicFirmware extends GhidraScript {
    private static final String CONTROL_REGISTER = "control";
    private static final String HASH = "8888272500188ff9b7260a1cb05f9bc634018455821d0f827a41b13733a53ac9";
    private static final CategoryPath MMIO_CATEGORY = new CategoryPath("/CASIC/AT6668-V6380");

    private StructureDataType layout(String name, int length) {
        return new StructureDataType(MMIO_CATEGORY, name, length, currentProgram.getDataTypeManager());
    }

    private static void register(StructureDataType type, int offset, String name, String note) {
        type.replaceAtOffset(offset, DWordDataType.dataType, 4, name, note);
    }

    private static void registers(StructureDataType type, int offset, int count, String name, String note) {
        type.replaceAtOffset(offset, new ArrayDataType(DWordDataType.dataType, count, 4),
            count * 4, name, note);
    }

    /** Map only observed register ranges. Never overwrite an existing mapping or user data. */
    private void peripheral(long base, String name, StructureDataType type, int count) throws Exception {
        monitor.checkCancelled();
        var memory = currentProgram.getMemory();
        var start = toAddr(base);
        long length = (long) type.getLength() * count;
        var end = start.add(length - 1);
        for (var existing : memory.getBlocks()) {
            if (existing.getStart().getAddressSpace().equals(start.getAddressSpace())
                    && existing.getStart().compareTo(end) <= 0
                    && existing.getEnd().compareTo(start) >= 0) {
                println("Preserving existing mapping overlapping " + name + ": " + existing.getName());
                return;
            }
        }
        var manager = currentProgram.getDataTypeManager();
        DataType resolved = manager.addDataType(type, DataTypeConflictHandler.DEFAULT_HANDLER);
        if (!resolved.isEquivalent(type) || resolved.getLength() != type.getLength()) {
            throw new IllegalStateException("Incompatible register type: " + type.getName());
        }
        var block = memory.createUninitializedBlock(name, start, length, false);
        block.setRead(true);
        block.setWrite(true);
        block.setExecute(false);
        block.setVolatile(true);
        DataType data = count == 1 ? resolved : new ArrayDataType(resolved, count, resolved.getLength());
        currentProgram.getListing().createData(start, data);
        currentProgram.getSymbolTable().createLabel(start, name.toLowerCase(Locale.ROOT),
            SourceType.ANALYSIS);
        currentProgram.getListing().setComment(start, CommentType.PLATE,
            "Observed AT6668 V6.3.8.0 firmware MMIO layout; synthetic register replay, not silicon validation. Undefined offsets are uncharacterized.");
    }

    private void mapPeripherals() throws Exception {
        var tracking = layout("TrackingSlot", 0x80);
        register(tracking, 0x00, CONTROL_REGISTER, "Enable command last; stop word 0x06000000.");
        register(tracking, 0x04, "carrier_nco", "32-bit carrier NCO command.");
        register(tracking, 0x08, "code_nco", "Carrier-aided code NCO command.");
        register(tracking, 0x0c, "correlation_config", "Tap and mode configuration.");
        register(tracking, 0x10, "code_phase_adjust", "Piecewise signed code-phase adjustment command.");
        register(tracking, 0x14, "symbol_epoch_config", "Mode, symbol phase and integration period.");
        registers(tracking, 0x1c, 11, "prn_config", "Shared code-generator words.");
        peripheral(0x50018000L, "CASIC_TRACKING", tracking, 48);

        var measurement = layout("MeasurementSlot", 0x40);
        registers(measurement, 0, 7, "correlations", "Packed signed correlator I/Q words; exact tap mapping depends on mode.");
        register(measurement, 0x1c, "status_aux", "Copied to channel snapshot.");
        register(measurement, 0x20, "code_epoch_phase", "Packed epoch and phase fields.");
        register(measurement, 0x24, "correlation_status", "Low 16 bits and bulk-copy gate.");
        register(measurement, 0x28, "whole_cycles", "Signed integer cycles accumulated by firmware.");
        register(measurement, 0x2c, "fractional_phase", "Full 32-bit phase register.");
        register(measurement, 0x30, "week_ms_increment", "Added to software week milliseconds.");
        register(measurement, 0x34, "code_phase", "Raw code phase.");
        peripheral(0x500c0000L, "CASIC_MEASUREMENTS", measurement, 48);

        var acquisition = layout("AcquisitionSlot", 0x100);
        register(acquisition, 0, CONTROL_REGISTER, "Start command last; stop word 0xc00.");
        register(acquisition, 4, "carrier_nco", "Tracking carrier command divided by 256, truncated.");
        register(acquisition, 8, "code_nco", "Acquisition-specific scaled code command.");
        register(acquisition, 0xc, "search_config", "Copied acquisition configuration.");
        register(acquisition, 0x10, "search_window", "Window or shifted search offset.");
        register(acquisition, 0x14, "integration_count", "Signal descriptor period minus one.");
        register(acquisition, 0x18, "mode_config", "Stock initialization 0x1404a.");
        registers(acquisition, 0x1c, 11, "prn_config", "Shared code-generator words, acquisition mode.");
        register(acquisition, 0x4c, "status", "Read on stop and polling.");
        register(acquisition, 0x50, "result_header", "Returned with candidates.");
        registers(acquisition, 0x58, 8, "candidate_offsets", "Low12 code offset; signed bits12..15 frequency index.");
        registers(acquisition, 0x78, 8, "candidate_power", "Raw candidate powers.");
        peripheral(0x50028000L, "CASIC_ACQUISITION", acquisition, 2);

        var aux = layout("AuxAcquisitionSlot", 0x40);
        register(aux, 0, CONTROL_REGISTER, "Start configuration; zero stops.");
        register(aux, 4, "status", "Result status returned to software.");
        register(aux, 8, "first_result", "Low24 result, bits24..30 auxiliary metadata.");
        register(aux, 0xc, "second_result", "Low24 result.");
        peripheral(0x50030000L, "CASIC_AUX_ACQUISITION", aux, 8);

        var timer = layout("GnssTimer", 0xe0);
        register(timer, 4, "initial_epoch_interval", "Initial nominal sample-clock interval.");
        register(timer, 8, "epoch_period", "Low26 period, signed high6 remainder.");
        register(timer, 0xc, "epoch_realign", "Low26 adjusted period, high6 count.");
        register(timer, 0x24, "elapsed_samples_tag", "Low26 elapsed samples, high6 tag.");
        register(timer, 0x30, "tag_snapshot", "Saved into per-tag timing diagnostics.");
        register(timer, 0x40, "pulse_width", "Width in timepulse-clock ticks.");
        register(timer, 0x44, "pulse_phase_adjust", "Signed-magnitude correction.");
        register(timer, 0x48, "pulse_period", "Initial configured clock rate minus two.");
        register(timer, 0x4c, "pulse_rate_adjust", "Rate correction shifted left 16.");
        register(timer, 0x8c, "pulse_control", "Mode/config applied at tag1.");
        registers(timer, 0xc0, 8, "latched_snapshot", "First word used by timepulse alignment.");
        peripheral(0x50008000L, "CASIC_GNSS_TIMER", timer, 1);

        var resetMailbox = layout("ResetMailbox", 0x54);
        registers(resetMailbox, 0, 2, "upgrade_magic", "0x12345678, 0x9abcdef0.");
        register(resetMailbox, 8, "uart_baud", "Current selected port baud.");
        register(resetMailbox, 0xc, "port_tag", "0x314d4f43 + (port << 24).");
        register(resetMailbox, 0x10, "clock_parameter", "Configuration +0x1838, hardware clock semantics unverified.");
        register(resetMailbox, 0x14, "upgrade_mode", "PCAS20 entry writes 1.");
        registers(resetMailbox, 0x48, 2, "reset_reason_magic", "Separate retained reset-reason record.");
        register(resetMailbox, 0x50, "reset_reason", "Consumed when reset status matches 0x100.");
        peripheral(0x40000000L, "CASIC_RESET_MAILBOX", resetMailbox, 1);

        var soc = layout("SystemControl", 0x94);
        register(soc, 0, "system_command", "Startup and reset-related commands; individual bits not fully characterized.");
        register(soc, 4, "hardware_id", "Read by the stock hardware identification routine.");
        register(soc, 0x10, "clock_config", "Clock-related startup configuration.");
        registers(soc, 0x30, 9, "startup_words", "Startup writes all ones.");
        register(soc, 0x74, "irq49_latch_candidate", "IRQ49 sets bit0 via read-modify-write; purpose unknown.");
        register(soc, 0x90, "profile_word", "Sixth board profile word, not factory-overlaid.");
        peripheral(0x40100000L, "CASIC_SYSTEM_CONTROL", soc, 1);

        var routing = layout("PinRoutingCandidate", 0x18);
        registers(routing, 0, 6, "routing_words", "Stock writes 05040302,000e0b0a,0,0,0,000e0000. Likely one selector byte per GPIO; electrical meaning unverified.");
        peripheral(0x40130000L, "CASIC_PIN_ROUTING_CANDIDATE", routing, 1);

        var boardIo = layout("BoardIoControl", 0x2c);
        register(boardIo, 0x24, "factory_profile_word3", "Factory overlay mask ffffffff; electrical purpose unknown.");
        register(boardIo, 0x28, "factory_profile_word4", "Factory overlay mask 00ffffff; electrical purpose unknown.");
        peripheral(0x41400000L, "CASIC_BOARD_IO_CONTROL", boardIo, 1);

        var uart = layout("UartController", 0x100);
        register(uart, 0, "format_control", "Stock enables bits 0 and 1.");
        register(uart, 4, "configuration_4", "Stock 0x18a.");
        register(uart, 8, "configuration_8", "Stock 0xe0.");
        register(uart, 0x18, "tx_data", "Fixed DMA destination.");
        register(uart, 0x1c, "rx_data", "Fixed DMA source.");
        register(uart, 0x20, "baud_divider", "Nearest integer clock/baud.");
        peripheral(0x40140000L, "CASIC_UART", uart, 4);

        var dma = layout("DmaChannel", 0x100);
        register(dma, 0, "source", "Source start address.");
        register(dma, 4, "source_fixed", "Stock 1 for peripheral source, 0 for incrementing buffer.");
        register(dma, 8, "destination", "Destination start address.");
        register(dma, 0xc, "destination_fixed", "Stock 1 for peripheral destination, 0 for incrementing buffer.");
        register(dma, 0x10, "length_and_config", "Low20 count; UART0/1 0x60c00000, UART2/3 0x63c00000.");
        register(dma, 0x1c, "current_destination", "UART RX producer pointer.");
        register(dma, 0x20, "control_status", "Write 2 to start/acknowledge; bit1 busy. TX setup writes 4.");
        peripheral(0x41000000L, "CASIC_DMA", dma, 12);

        var periodicTimer = layout("PeriodicTimer", 0x14);
        register(periodicTimer, 0, CONTROL_REGISTER, "Stock 0x000c00ff.");
        register(periodicTimer, 4, "period", "Stock initialization 208000000.");
        register(periodicTimer, 0xc, "irq_ack", "IRQ58 writes 1.");
        register(periodicTimer, 0x10, "configuration_10", "Stock clears before start.");
        peripheral(0x40110000L, "CASIC_PERIODIC_TIMER", periodicTimer, 1);

        var rf = layout("RfSerialController", 0x20);
        registers(rf, 0, 3, "initialization", "Stock writes 4, 10, 14.");
        register(rf, 0xc, "transmit", "Register address, then big-endian data bytes.");
        register(rf, 0x10, "receive", "Receive byte.");
        register(rf, 0x14, "status", "Bits 0 and 1 tested by transaction routines.");
        register(rf, 0x1c, "chip_select", "Active-low CS0/CS1.");
        peripheral(0x40150000L, "CASIC_RF_SERIAL", rf, 1);

        var bb = layout("BasebandFrontEnd", 0x100);
        register(bb, 0, "mode", "Stock 0x300e or 0x304e depending on configured mode.");
        register(bb, 4, "configuration", "Stock 0x0f08bbbb.");
        register(bb, 8, "calibration", "Five six-bit fields from wrapping calibration accumulators.");
        registers(bb, 0xc, 4, "input_config", "Per-input packed configuration.");
        register(bb, 0x3c, "detector_threshold", "Packed mode and threshold parameters.");
        register(bb, 0x40, "input_reset", "Cleared by input initialization.");
        register(bb, 0x44, "detector_period", "Packed period configuration.");
        registers(bb, 0x80, 8, "peak_frequency", "High4 source index, signed low28 normalized frequency.");
        registers(bb, 0xa0, 8, "peak_status", "Bit31 valid, signed metric bits8..14.");
        registers(bb, 0xe0, 3, "calibration_status", "Low bytes exported in calibration report.");
        registers(bb, 0xf0, 4, "calibration_correction", "Signed low10 corrections; final word also has signed bits16..25.");
        peripheral(0x50000000L, "CASIC_BASEBAND_FRONTEND", bb, 1);

        var detector = layout("InterferenceMonitor", 0x5c);
        register(detector, 0, CONTROL_REGISTER, "Stock initialization 0x5863.");
        registers(detector, 4, 4, "source_nco", "Per-source NCO command.");
        registers(detector, 0x14, 4, "source_config", "Per-source configuration words.");
        registers(detector, 0x24, 4, "source_threshold", "0xc0001a7a OR threshold shifted left 14.");
        registers(detector, 0x34, 4, "source_constant", "Stock 0x1b0018ed.");
        registers(detector, 0x44, 4, "complex_monitor", "Packed signed 16-bit I and Q.");
        register(detector, 0x58, "status_snapshot", "Copied into calibration/monitor status.");
        peripheral(0x50010700L, "CASIC_INTERFERENCE_MONITOR", detector, 1);

        var nav = layout("NavigationCodec", 0xd4);
        register(nav, 0x00, "beidou_bch_word", "Bidirectional D1/D2 BCH word transaction; upper result bits signal error.");
        register(nav, 0x04, "gps_parity_word", "Bidirectional GPS LNAV word, including preceding D29/D30.");
        registers(nav, 0x08, 3, "glonass_input", "Three words written in descending address order.");
        registers(nav, 0x14, 3, "glonass_result", "Three result words; last word bit31 is returned as status.");
        register(nav, 0xc0, "b1c_soh_low", "Low 32 bits of 51-bit coded SOH.");
        register(nav, 0xc4, "b1c_soh_high", "High 19 bits of coded SOH.");
        register(nav, 0xd0, "b1c_soh_status", "Bit26 is checked; no corrected SOH is read.");
        peripheral(0x500c8000L, "CASIC_NAVIGATION_CODEC", nav, 1);
    }

    private void label(long address, String name, String note) throws Exception {
        monitor.checkCancelled();
        var a = toAddr(address);
        var f = currentProgram.getFunctionManager().getFunctionAt(a);
        if (f != null && f.getSymbol().getSource() != SourceType.USER_DEFINED) {
            f.setName(name, SourceType.ANALYSIS);
        } else if (currentProgram.getSymbolTable().getSymbols(a).length == 0) {
            currentProgram.getSymbolTable().createLabel(a, name, SourceType.ANALYSIS);
        }
        String existing = currentProgram.getListing().getComment(CommentType.PLATE, a);
        if (existing == null || existing.isBlank()) {
            currentProgram.getListing().setComment(a, CommentType.PLATE, note);
        } else if (!existing.contains(note)) {
            currentProgram.getListing().setComment(a, CommentType.PLATE, existing + "\n" + note);
        }
    }
    @Override
    protected void run() throws Exception {
        byte[] image = new byte[0x2d054];
        if (currentProgram.getMemory().getBytes(toAddr(0x10000000), image) != image.length) {
            throw new IllegalArgumentException("Incomplete decoded navigation image");
        }
        if (!HASH.equals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image)))) {
            throw new IllegalStateException("Labels apply only to verified AT6668 V6.3.8.0 specimen");
        }
        label(0x1001681cL, "casic_consume_uart_ports", "IRQ56 updates two DMA producer indices, runs binary and ASCII parsers, dispatches deferred actions.");
        label(0x10015e20L, "casic_parse_nmea_byte", "Stateful dollar/star/checksum/CRLF scanner, bounded length.");
        label(0x10022ac4L, "casic_drain_nmea_rx", "Consume until captured producer index, copy completed sentence, dispatch PCAS.");
        label(0x1001b1c4L, "casic_dispatch_pcas_command", "Checksum-valid exact PCAS20 with no fields returns deferred action 3; PCAS20,UOR is rejected in this specimen.");
        label(0x100143b4L, "casic_apply_deferred_command", "Action 3 requests online-upgrade reset via mailbox at 0x40000000; other actions apply config/reset reasons.");
        label(0x10004450L, "casic_request_reset_reason", "Write two magic words and reset reason into separate retained mailbox, set SoC control bit3.");
        label(0x10020f2aL, "casic_init_uart", "Set format OR 3, 0x18a, 0xe0 and rounded baud divider.");
        label(0x1001b6d8L, "casic_init_uart_with_dma", "Initialize UART, RX DMA and TX DMA in that order.");
        label(0x10004170L, "casic_set_uart_baud", "Baud range 1200 through 1843200, nearest integer divider.");
        label(0x100235d6L, "casic_set_uart_format", "Write format OR 3.");
        label(0x100112e8L, "casic_init_uart_rx_dma", "UART indices 0..3 use DMA channels 1, 2, 8, 10.");
        label(0x10011230L, "casic_init_uart_tx_dma", "UART indices 0..3 use DMA channels 0, 3, 9, 11.");
        label(0x10011280L, "casic_start_uart_tx_dma", "Set buffer source and low20 count, then write control 2.");
        label(0x100112b8L, "casic_uart_tx_dma_idle", "Test DMA control bit1 clear.");
        label(0x10004120L, "casic_uart_rx_producer_index", "Current DMA destination minus ring base, clamp out-of-range to zero.");
        label(0x10004150L, "casic_uart_rx_dma_ack", "Write RX DMA control 2.");
        label(0x1001b45cL, "casic_enqueue_uart_bytes", "7000-byte TX ring; per-call admission reserves 100 bytes, not in-flight DMA ownership.");
        label(0x1002358eL, "casic_schedule_uart_tx_chunk", "Submit at most 1024 contiguous bytes and advance consumer immediately; possible in-flight overwrite.");
        label(0x1001b030L, "casic_parse_uart_byte", "Stateful BA CE scanner and length gate, payload up to 3084 aligned bytes.");
        label(0x10023446L, "casic_linearize_uart_frame", "Copy body from RX ring with wrap.");
        label(0x100221e4L, "casic_validate_uart_checksum", "Validate exact body size and additive little-endian 32-bit checksum.");
        label(0x10022216L, "casic_drain_uart_rx", "Consume until captured producer index, dispatch validated frames.");
        label(0x10021e80L, "casic_signal_selection_command", "Empty 06/0F returns 12-byte configuration; last word is active signal mask.");
        label(0x100044f0L, "casic_init_clock_controls", "Write packed clock configuration and nine all-ones words.");
        label(0x10004510L, "casic_init_soc_config", "Initialize six candidate pin-routing words at 0x40130000; byte selectors correlate with UART and PPS pins, not electrically verified.");
        label(0x10004538L, "casic_set_system_latch_bit", "Read-modify-write sets bit n at 0x40100074; IRQ49 sets bit0.");
        label(0x10004444L, "casic_read_hardware_id", "Read hardware identification word at 0x40100004.");
        label(0x1000454cL, "casic_read_board_profile", "Read six RTC, board IO and system profile words for diagnostics.");
        label(0x10013eacL, "casic_build_board_profile", "Populate board profile from image defaults.");
        label(0x10013f78L, "casic_overlay_factory_profile", "Accept each factory word only if its partner XOR is aaaaaaaa, then overlay the allowed mask.");
        label(0x10029b12L, "casic_configure_dma_descriptor", "Copy first four descriptor words and sum remaining nine into channel +0x10; does not start DMA.");
        label(0x10020e3aL, "casic_init_flash_dma", "Initialize SPI flash and DMA channels6/7.");
        label(0x10013e54L, "casic_retained_checksum32", "Sum complete LE32 words modulo 2^32, XOR 5a5a3c3c.");
        label(0x100154a0L, "casic_retained_checksum16", "Sum complete LE16 words, XOR 5a5a3c3c, fold halves and truncate.");
        label(0x1002a93aL, "casic_duplicate_config_snapshot", "Write two identical 0x3a8-byte records, each with checksum, length 0x3a0 and payload.");
        label(0x100144d0L, "casic_save_retained_navigation", "Save navigation state in backup RAM at 0x40000000.");
        label(0x100149b8L, "casic_restore_retained_navigation", "Restore configuration and navigation cache; retained address span reaches 0x40003d87.");
        label(0x10004594L, "casic_apply_control_profile", "Write six profile words to RTC, IO and SoC control registers.");
        label(0x10004350L, "casic_init_periodic_timer", "Program timer at 0x40110000; IRQ58 acknowledges +0xc.");
        label(0x100044b8L, "casic_request_reset_mailbox", "Six-word mailbox, COM port tag, then SoC control bit3.");
        label(0x10004474L, "casic_consume_reset_reason", "Check reset-status bits and two magic words; consume reset reason.");
        label(0x100235e6L, "casic_init_rf_serial", "Initialize RF serial controller at 0x40150000.");
        label(0x10010e04L, "casic_write_rf_register", "7-bit address and four big-endian data bytes, active-low chip select.");
        label(0x10010e44L, "casic_read_rf_register", "Address OR 0x80, then four zero transmit bytes; return big-endian data word.");
        label(0x100235faL, "casic_patch_rf_dividers", "Patch register 5 from packed clock configuration; overflowing fields are not clipped.");
        label(0x10023622L, "casic_apply_rf_profile", "Write RF registers 0..10 after patching divider word.");
        label(0x10023646L, "casic_read_rf_profile", "Read sixteen live RF registers without register writes.");
        label(0x10029b4eL, "casic_decode_pll_ratios", "Build rational RF frequency ratios from packed primary and auxiliary RF words.");
        label(0x10007e4cL, "casic_compute_clock_scales", "Rounded sample and auxiliary rates, exact ratio residual, f64 reciprocals; scaled sample rate truncated.");
        label(0x1001d1feL, "casic_compute_carrier_alias", "Compute LO, IF and NCO; single Nyquist fold shifts both stored LO and IF in same direction.");
        label(0x10020f54L, "casic_select_rf_path_variant", "Fixed mapping 0xa210; variant 2 enables 0xb instead of 7, replacing GLONASS path with L5-frequency descriptor.");
        label(0x100045ecL, "casic_signal_mask_for_paths", "Union of supported signal bits for enabled frequency paths.");
        label(0x10004678L, "casic_filter_signal_selection", "Intersect capability and requested masks, apply variant, return effective mask and mapping-change bit30.");
        label(0x10008018L, "casic_init_monitor_sources", "Select four clock descriptors and NCOs for interference monitor.");
        label(0x10011338L, "casic_select_rf_aux_profile", "Select RF register 7 profile from third frequency mapping nibble.");
        label(0x10003dd0L, "casic_init_baseband_frontend", "Initialize mode, configuration and calibration MMIO.");
        label(0x10003cecL, "casic_apply_input_config", "Four packed input words; clear input reset register.");
        label(0x10003c9cL, "casic_configure_detector_mode", "Pack mode, period and threshold controls.");
        label(0x10003c58L, "casic_init_interference_monitor", "Program four source configurations and start monitor at 0x50010700.");
        label(0x1001c2d0L, "casic_collect_interference_peaks", "Eight slots; valid bit, signed Q28 frequency, signed7 metric; compact report.");
        label(0x10006170L, "casic_update_monitor_power", "Four packed signed complex samples; f32 power IIR and count-based shift.");
        label(0x10003d58L, "casic_update_frontend_calibration", "Five signed10 corrections, wrapping u16 accumulators, packed six-bit outputs.");
        label(0x10003d4cL, "casic_read_calibration_status", "Read low bytes of three baseband status registers.");
        label(0x1002ae2aL, "casic_rf_profile_command", "06/F0 empty live read, four-byte cached read, 0x38-byte write.");
        label(0x1002ae9eL, "casic_control_snapshot_command", "06/F1 empty reads control registers; 0x38-byte payload writes controls.");
        label(0x100221caL, "casic_factory_snapshot_command", "06/F2 returns first 128 cached factory bytes.");
        label(0x10015a3cL, "casic_emit_rf_diagnostics", "0A/00 68-byte peak report and 0A/01 40-byte calibration report, one-shot or periodic.");
        label(0x100158fcL, "casic_dispatch_binary_command", "Dispatch validated command body, emit response and ACK/NAK.");
        label(0x100154c0L, "casic_emit_binary_frame", "Serialize payload with BA CE sync and additive 32-bit checksum; header, body and checksum are separately admitted, so a partial frame can be queued.");
        label(0x10023afaL, "casic_reference_phase_integrate", "Exact rational IF-cycle integration; retained 64-bit remainder, Q20 fraction exported in Q26 representation.");
        label(0x10004c78L, "casic_ingest_tracking_snapshot", "Reads elapsed samples/tag and 48 tracking channel cycle and phase snapshots.");
        label(0x10004b74L, "casic_finalize_phase_increment", "Subtracts hardware accumulated cycles from reference; resets per-channel accumulator. Uses elapsed report ticks.");
        label(0x10004994L, "casic_build_raw_observation", "Class 13/02 0x930 payload; RTC latch, cumulative ticks, 48 channel rows. Resets report tick accumulator.");
        label(0x10004e98L, "casic_measurement_irq_snapshot", "IRQ2. Phase finalization precedes navigation-busy gate; emulation proves a skipped delivery can corrupt next phase difference despite valid flag.");
        label(0x100218c8L, "casic_queue_epoch_period", "Rounds nominal ticks per interval and packs signed 6-bit remainder in high bits. Stages flag bit0.");
        label(0x1002a522L, "casic_plan_epoch_alignment", "Schedules sample-count adjustment across multiple intervals; stages period and phase commands.");
        label(0x1001c406L, "casic_commit_timing_commands", "Tag 1 commits staged period and pulse configuration; phase adjustment commits on any tag.");
        label(0x100136f8L, "casic_init_timepulse_counter", "Programs period hz-2, zero rate adjustment, width in ticks and mode2; nominal tick clock 7*baseband clock.");
        label(0x10013474L, "casic_plan_timepulse_alignment", "Uses GNSS epoch, capture counter, frequency estimate and calibration offsets. Plans signed phase correction and retains fractional remainder.");
        label(0x1002a616L, "casic_apply_timepulse_adjustments", "Sign-magnitude phase write at 50008044; changed integer rate correction shifted 16 at 5000804c.");
        label(0x1002a656L, "casic_update_timing_controls", "Coordinates timepulse planning with staged epoch schedule and pulse configuration.");
        label(0x10023202L, "casic_subtract_split_timestamp", "Subtract integer milliseconds and Q30 fraction, then normalize.");
        label(0x10023216L, "casic_add_split_timestamp", "Add integer milliseconds and Q30 fraction, then normalize.");
        label(0x1001a842L, "casic_normalize_split_timestamp", "Normalize signed fraction to [-2^29,2^29), carrying integer milliseconds.");
        label(0x10002dc4L, "casic_split_binary64_milliseconds", "Round binary64 milliseconds into integer and signed Q30 fraction.");
        label(0x10013c8cL, "casic_clock_range_to_timestamp", "Clock range metres to split Q30 milliseconds; rejects large magnitude.");
        label(0x10013c34L, "casic_normalize_constellation_weeks", "Five epoch offsets 0,1356,834,1024,1024 and integer TOW rollover.");
        label(0x10021862L, "casic_extract_navigation_clock_states", "Exports five range biases and variances, rate and status.");
        label(0x10013cd4L, "casic_export_constellation_times", "Subtract clock range/c from raw epoch; system offset, week, validity and uncertainty.");
        label(0x10013be8L, "casic_select_output_time_scale", "Select requested time scale, with preferred valid clock fallback.");
        label(0x1001397cL, "casic_split_time_of_day", "Nearest centisecond; retains signed millisecond rounding remainder and Q30 fraction.");
        label(0x10013ac4L, "casic_convert_gregorian_calendar", "Converts system day count to Gregorian date and preserves leap second label.");
        label(0x100139c0L, "casic_apply_utc_leap_and_polynomial", "Broadcast UTC model, leap transition window, separate polynomial correction in ns.");
        label(0x100219b6L, "casic_modular_week_difference", "Resolve modulo256 week difference.");
        label(0x10021a06L, "casic_build_time_scale_records", "Build five 0x24-byte time records; third bypasses UTC adjustment.");
        label(0x1000e730L, "casic_select_utc_model_fallback", "UTC cache fallback with GPS/BDS 14-second leap-field offset.");
        label(0x1002a71eL, "casic_update_time_scale_output", "Orchestrates clock-to-time conversion, qualification and calendar records.");
        label(0x10004da0L, "casic_read_packed_fine_capture", "Read packed capture at 0x50010778 and elapsed tick/tag at 0x50008024.");
        label(0x100217d2L, "casic_apply_packed_fine_capture", "Subtract upper 11-bit integer ms and low21 * 2^23 / 2046 Q30-ms units.");
        label(0x10013dc8L, "casic_qualify_best_clock", "Highest clock status, preferred tie; qualification counter does not reset here on status loss.");
        label(0x10002e64L, "casic_split_timestamp_to_f32_seconds", "Convert split Q30 milliseconds to binary32 seconds.");
        label(0x1000fcd8L, "casic_finalize_navigation_timing", "Applies packed capture and updates exported time and RTC state.");
        label(0x1001375cL, "casic_estimate_oscillator_q31", "Latched RTC+0x3c 32-bit and RTC+0x24 high16 counters, nominal sample rate and navigation range-rate; Q31 estimate, 400 ppm gate, retained output on rejection.");
        label(0x10013854L, "casic_align_rtc_epoch", "Separate RTC alignment; near 16-second boundary applies negative Q31 frequency and sign-magnitude 32768 Hz phase correction.");
        label(0x1002b296L, "casic_emit_measurement_diagnostics", "Class13 raw observations 02, per-tag snapshots 03, timing state 07; per-port persistent and one-shot flags.");
        label(0x1002275eL, "casic_emit_navigation_diagnostics", "Class11 rate-divided navigation and timing diagnostics, including 09 oscillator/RTC state.");
        label(0x10029a0L, "casic_init_interrupt_priorities", "AIRCR PRIGROUP4; IRQ2=0x60; IRQ56=0x90.");
        label(0x10003a64L, "casic_read_correlator_bank", "Copies selected channel correlators and packed epoch metadata from the 48-slot measurement bank.");
        label(0x100064dcL, "casic_accumulate_six_complex_taps", "Accumulates six signed complex taps and prompt energy; scheduled coherent boundary adds six squared magnitudes.");
        label(0x100073c4L, "casic_accumulate_carrier_statistics", "Forms adjacent prompt dot/cross and squared-prompt statistics, schedules discriminator and loop updates.");
        label(0x100070f0L, "casic_frequency_discriminator", "Cross divided by asymmetrically smoothed dot, scaled by coherent interval parameter; half-step IIR.");
        label(0x10007180L, "casic_phase_discriminator", "Smoothed prompt IQ divided by energy and scaled by 0.1592; data-bit-insensitive small-angle proxy.");
        label(0x10013ff8L, "casic_generate_carrier_loop_gains", "Constructs five FLL/PLL gain coefficients from two configuration bytes.");
        label(0x1002494eL, "casic_update_frequency_loop_scale", "Quadratic channel-quality gain adaptation with minimum floor and signed metric clamped 15..42.");
        label(0x100072a0L, "casic_hybrid_carrier_loop_update", "Combined FLL/PLL update with selectable order, float acceleration and Q15-Hz frequency states.");
        label(0x1001cb64L, "casic_smooth_carrier_aiding_command", "Adds loop output to base carrier command and smooths carrier aid with power-of-two IIR.");
        label(0x100039f0L, "casic_program_tracking_ncos", "Writes carrier NCO then independently computes carrier-aided code NCO.");
        label(0x100039b0L, "casic_program_aided_code_nco", "Converts code correction and smoothed carrier command through signal-specific gains.");
        label(0x1001a8d4L, "casic_classify_correlation_peak", "Five-tap maximum and correlation-shape tests.");
        label(0x100060fcL, "casic_dll_discriminator_family_a", "Piecewise normalized tap-power difference with offsets for selected maximum; low-power guard.");
        label(0x10006088L, "casic_dll_discriminator_family_b", "Alternate tap-pair selection and coefficients for a different signal family.");
        label(0x1001a86cL, "casic_select_coherent_grouping", "Selects frequency discriminator group length; sets reciprocal integration scaling and gain coefficient word.");
        label(0x1001a5b0L, "casic_init_symbol_synchronizer", "Selects signal-specific simple or frequency-aided synchronization; fixed Galileo E1C and NH secondary sequences.");
        label(0x10005788L, "casic_accumulate_symbol_phase_power", "Circular candidate symbol window, fixed secondary-code wipeoff and coherent power accumulation.");
        label(0x1001bea4L, "casic_search_symbol_alignment", "Simple synchronization; histogram confidence and returned alignment offset.");
        label(0x10005964L, "casic_accumulate_phase_frequency_grid", "Circular candidate alignment and signed-frequency-bin complex rotation, then compressed power accumulation.");
        label(0x10023ecaL, "casic_search_symbol_and_frequency", "Frequency-aided synchronization; reverses existing secondary-code wipeoff before candidate search.");
        label(0x10023d76L, "casic_select_symbol_phase_peak", "Compares maximum phase power against opposite half-window with 12.5 percent margin.");
        label(0x10023df2L, "casic_select_phase_frequency_peak", "Joint phase and frequency histogram peak selection and history update.");
        label(0x10023d4aL, "casic_confirm_symbol_phase_history", "Recent alignment history scored with positive matches and configurable mismatch penalty.");
        label(0x1001bf66L, "casic_robust_sync_frequency_estimate", "Two-pass frequency-bin consensus; signed result is applied through the carrier NCO.");
        label(0x10023cbeL, "casic_symbol_differential_dot", "Signed dot product of successive complex symbols after arithmetic shift by four.");
        label(0x1001bdf6L, "casic_update_symbol_polarity_confidence", "Masked pattern match or complement; signed confidence saturates at plus/minus 100.");
        label(0x1001be34L, "casic_pack_navigation_symbol", "Packs bit at current 32-bit position and rolls previous complex symbol.");
        label(0x10003a30L, "casic_program_symbol_epoch_alignment", "Writes per-channel +0x14 mode, phase offset, and period; negative phase suppresses write.");
        label(0x100248caL, "casic_apply_symbol_sync_result", "Programs mode 6 alignment and optional carrier frequency aid.");
        label(0x1001bd44L, "casic_apply_navigation_epoch_alignment", "Programs mode 7 alignment using decoded navigation timing.");
        label(0x1001bceaL, "casic_compose_tracking_status", "Composes lock, symbol sync, navigation timing and other status bits; not a slip-free guarantee.");
        label(0x1001cb26L, "casic_demote_tracking_on_loss", "Selects assisted reacquisition or stopped state; clears quality fields.");
        label(0x10003e88L, "casic_program_prn_generator", "Shared 11-word PRN config: verified C/A, BeiDou B1I/B2I, Galileo E1B/E1C first chips and B1C Weil seeds/positions.");
        label(0x1000399cL, "casic_program_tracking_prn", "Writes shared PRN words at tracking slot +0x1c.");
        label(0x100038a0L, "casic_start_acquisition_slot", "Programs search and PRN parameters, acquisition NCOs, then final start control.");
        label(0x1001b550L, "casic_program_acquisition_ncos", "Reduced-scale acquisition carrier and code commands.");
        label(0x1001b592L, "casic_read_acquisition_candidates", "Returns raw candidate powers, 12-bit code positions and signed four-bit frequency indexes.");
        label(0x1001b53aL, "casic_stop_acquisition_slot", "Writes 0xc00 then returns status register.");
        label(0x1002353aL, "casic_commit_acquisition_control", "Packs descriptor control and search phase/mode fields.");
        label(0x1001b5eaL, "casic_start_aux_acquisition", "Writes one of eight auxiliary acquisition control words.");
        label(0x1001b5f8L, "casic_stop_aux_acquisition", "Clears auxiliary control word.");
        label(0x1001b606L, "casic_read_aux_acquisition", "Reads status and two packed low24 results.");
        label(0x10003b00L, "casic_program_code_phase_shift", "Piecewise signed code correction packing around +/-0x32000.");
        label(0x1001b62cL, "casic_commit_tracking_control", "Final tracking enable/control word.");
        label(0x10003bc0L, "casic_configure_tracking_slot", "Integration, code correction, correlation, PRN and NCO programming before final enable.");
        label(0x1001b89eL, "casic_initialize_tracking_slot", "Initializes software tracking and hardware, but leaves measurement phase accumulator/history intact.");
        label(0x1002355aL, "casic_stop_tracking_slot", "Writes 0x06000000 to tracking control.");
        label(0x100050acL, "casic_tracking_irq_and_deferred_stop", "IRQ1 handler; deferred slot stop does not reset phase history/accumulator.");
        label(0x100242b6L, "casic_frequency_search_completion", "Starts or polls search, applies NCO correction, selects tracking state or timeout.");
        label(0x1001bbd8L, "casic_initialize_related_signal", "Transfers identity, frequency aid and code alignment to another tracking slot.");
        label(0x100238f2L, "casic_transfer_related_code_alignment", "Derives related-signal code phase from source code counter and descriptor-specific ratio/offset.");
        label(0x1002393aL, "casic_schedule_b1c_from_b1i", "Uses B1I source to initialize B1C if enabled and not already assigned; independent carrier arc.");
        label(0x10023982L, "casic_schedule_related_band", "Schedules supported related-band signal using source epoch and assignment bitmaps.");
        label(0x1001a79cL, "casic_advance_tracking_integration", "Advances coherent integration stages at code boundaries.");
        label(0x10003814L, "casic_gps_word_parity_mmio", "Write/read at 0x500c8004; previous D29/D30 included in input.");
        label(0x10003820L, "casic_glonass_string_codec_mmio", "Three input words and three result words; returns high status bit.");
        label(0x10003844L, "casic_b1c_soh_check_mmio", "Packs 51-bit SOH BCH word; returns status bit26, not a corrected SOH.");
        label(0x1000385cL, "casic_crc24q_msb", "Zero-initialized CRC-24Q remainder of MSB-first packed words.");
        label(0x1002352eL, "casic_beidou_d1_d2_bch_mmio", "Write/read at 0x500c8000; top two result bits tested by callers.");
        label(0x1000d6c0L, "casic_gps_validate_tlm_how", "Validates preamble, parity status, HOW time and subframe consistency.");
        label(0x1002807eL, "casic_gps_validate_subframe_words", "Nine word checks, atomic normalization on success; error marked in first word.");
        label(0x10027c7aL, "casic_gps_unpack_lnav_ephemeris", "Extracts 64-byte raw ephemeris from three 10-word normalized subframes.");
        label(0x1000e904L, "casic_adjust_week_for_ephemeris", "Selects adjacent week for time of ephemeris relative to transmission time.");
        label(0x1000d84cL, "casic_gps_advance_navigation_time", "Advances GPS navigation time by 20 ms per symbol.");
        label(0x1001aa70L, "casic_dispatch_navigation_symbols", "Dispatches 32 packed hard navigation bits by signal family and sequence.");
        label(0x1000c7bcL, "casic_b1c_match_prn_header", "Exact PRN BCH(21,6) sequence or complement; no error correction.");
        label(0x1002647eL, "casic_b1c_validate_sf1", "PRN pattern plus SOH hardware check; determines frame polarity.");
        label(0x1001e60cL, "casic_b1c_deinterleave_index", "Maps 1728 interleaved symbols into SF2/SF3 packed destinations.");
        label(0x1002650eL, "casic_b1c_deinterleave_buffer", "Copies buffered hard symbols into deinterleaved frame.");
        label(0x1001e676L, "casic_b1c_acquire_frame", "Searches 1800-symbol frame window for SF1 and restores buffered data.");
        label(0x1002654eL, "casic_b1c_accept_systematic_subframes", "Checks CRC over 600/264 systematic bits; observed path does not decode LDPC parity.");
        label(0x10026362L, "casic_b1c_extract_week_tow", "13-bit BDT week; hour times 3600 plus SOH times 18 seconds.");
        label(0x100264e2L, "casic_b1c_frame_epoch_10ms", "100 times frame-start TOW plus received-symbol offset plus one.");
        label(0x1000c7f0L, "casic_b1c_advance_navigation_time", "10 ms symbol ticks, week rollover, initial time from accepted SF2.");
        label(0x100266e6L, "casic_b1c_consume_symbol_batch", "Processes 32 hard navigation bits and advances time.");
        label(0x10028f8aL, "casic_convolution_inverse_check", "Rate-1/2 K=7 inverse filters; stops at disagreement, not Viterbi.");
        label(0x1001fbbaL, "casic_sbas_convolution_inverse_check", "Inverse convolution filters with initial state and output-bit offset.");
        label(0x1001fc74L, "casic_galileo_transpose_interleaver", "Reorders packed symbols for Galileo page decode.");
        label(0x10027626L, "casic_galileo_decode_inav_pages", "Decodes two page halves, ignoring inverse-filter return; caller checks CRC.");
        label(0x100276f2L, "casic_galileo_store_inav_word", "Stores decoded I/NAV word and reception metadata.");
        label(0x10027206L, "casic_b1c_dispatch_ephemeris", "Routes newly received SF2/SF3 and calls orbit record unpacker.");
        label(0x1001e354L, "casic_b1c_unpack_ephemeris", "Unpacks B-CNAV1 raw orbit/clock record; normalized fields independently verified through scale converter.");
        label(0x1000e4d8L, "casic_scale_gps_lnav_ephemeris", "Converts raw GPS ephemeris to 20 binary64 physical fields plus toc/toe and constellation.");
        label(0x10000b08L, "casic_scale_b1c_ephemeris", "Scales B-CNAV1 orbit, modern drift terms and clock coefficients to normalized record.");
        label(0x1001fa72L, "casic_select_beidou_ephemeris_converter", "Dispatches legacy BDS and modern B-CNAV1 conversion.");
        label(0x1000e670L, "casic_select_normalized_ephemeris", "Selects normalized broadcast ephemeris and returns Kepler or GLONASS model kind.");
        label(0x10001998L, "casic_propagate_kepler_satellite", "Clock correction at SV time, position at corrected transmit time. f64 XYZ/clock range, f32 velocity/rate. Clock derivative uses toe; B1C velocity omits radial A_dot and half of mean-motion derivative.");
        label(0x100010c8L, "casic_kepler_reference_mean_motion", "Constellation-dependent sqrt(mu) divided by sqrt(A)^3.");
        label(0x10012c08L, "casic_iterate_kepler_eccentric_anomaly", "Fixed-point E=M+e*sin(E), bounded iteration and 1e-12 convergence threshold.");
        label(0x10002e28L, "casic_split_epoch_to_seconds", "Signed integer milliseconds plus signed Q30 fractional milliseconds.");
        label(0x10012bc8L, "casic_wrapped_relative_ephemeris_seconds", "Subtract reference seconds, wrap signed integer ms at half-week, add Q30 fraction.");
        label(0x100132d0L, "casic_glonass_ecef_derivative", "Rotating ECEF gravity, J2, centrifugal and Coriolis plus broadcast acceleration; six binary64 derivatives.");
        label(0x100022d0L, "casic_propagate_glonass_rk4", "Signed 30-second RK4 steps and final partial step after satellite-clock correction.");
        label(0x10020faaL, "casic_initialize_satellite_state_cache", "48 records of 0x70 bytes, default interval 60 seconds.");
        label(0x10029d92L, "casic_choose_satellite_cache_start", "Phased base epoch on 16384 ms grid, minus 4096 ms.");
        label(0x10029dbaL, "casic_maintain_satellite_state_endpoints", "Propagates two 48-byte state endpoints or rolls the newer endpoint forward.");
        label(0x10029f22L, "casic_update_tracking_satellite_caches", "Updates valid channel-specific satellite cache records and expires unused entries.");
        label(0x1002a006L, "casic_get_interpolated_navigation_state", "Validates identity/time window and interpolates main navigation satellite record.");
        label(0x10012758L, "casic_interpolate_satellite_hermite", "Cubic Hermite position and clock range; f32 derivative. Absolute clock endpoints narrowed to f32 before cancellation, causing rate precision loss.");
        label(0x10020fd0L, "casic_assemble_navigation_satellite_records", "Selects and deduplicates cached satellite states for valid measurement records.");
        label(0x100174d8L, "soft_binary64_sine", "Software binary64 sine, independently replayed.");
        label(0x10002590L, "soft_binary64_cosine", "Software binary64 cosine, independently replayed.");
        label(0x10017ac4L, "soft_binary64_sqrt", "Software binary64 square root, independently replayed.");
        label(0x10002f5cL, "casic_rotate_satellite_earth_rotation", "Small-angle ECEF rotation using supplied range metres in d0; position only.");
        label(0x1001dcd0L, "casic_ecef_difference_f64", "Three binary64 vector components, receiver minus satellite.");
        label(0x1001dcd6L, "casic_ecef_range_and_los_f64", "Binary64 norm and normalized line of sight; output direction guard.");
        label(0x1000a9c8L, "casic_range_and_los_with_earth_rotation", "Rotates temporary satellite position and computes range in d0 plus binary32 LOS.");
        label(0x10000748L, "casic_prepare_navigation_geometry_history", "Rotates current satellite position but not velocity; contiguous history uses corrected prior XYZ, fallback extrapolates unrotated XYZ.");
        label(0x1002561eL, "casic_predict_code_doppler_carrier_residuals", "Code uses satellite and receiver clocks, atmosphere, group delay and calibration. Doppler projects unrotated velocity against corrected LOS; carrier difference uses current and previous geometry.");
        label(0x10009140L, "casic_lookup_signal_calibration", "Selects signal/channel code calibration from 22 entries of 12 bytes; fallback zero.");
        label(0x1000f218L, "casic_convert_phase_and_doppler_observation", "Converts carrier frequency and phase increment to metres and metres per second; substitutes Doppler integration when phase increment invalid.");
        label(0x100115c0L, "casic_predict_klobuchar_ionosphere", "GPS/BDS broadcast coefficients; type1 skips geomagnetic term; integer-second local time and binary32 result.");
        label(0x10011398L, "casic_select_broadcast_ionosphere_model", "Selects global broadcast ionosphere record by score, mode 1/3/5/0.");
        label(0x10029d0eL, "casic_select_ionosphere_delay", "Grid candidate, mode5 spherical-harmonic model or broadcast Klobuchar fallback.");
        label(0x10011fa0L, "casic_estimate_troposphere_zenith", "2.47*exp(-0.000133*max(height,0)) metres; zero above 200 km.");
        label(0x10011fe8L, "casic_map_troposphere_slant", "Zenith delay divided by sin(abs(elevation))+0.0121.");
        label(0x10002d74L, "casic_signal_ionosphere_scale", "Signal-specific scale lookup, default 1.0; reference frequency requires qualification.");
        label(0x10012554L, "casic_apply_atmospheric_corrections", "Compute per-satellite angles, scale ionosphere per signal and store ionosphere/troposphere range delays.");
        label(0x10029ec6L, "casic_validate_group_delay_freshness", "Packed modulo1024 week, validity bit, 2^26-ms time bin; approximate age window.");
        label(0x10012178L, "casic_select_gps_group_delay", "Fresh signed cache or LNAV TGD fallback; L2 scaled by squared frequency ratio; L5 needs valid cache.");
        label(0x10012218L, "casic_select_beidou_group_delay", "Two signed cache pairs with separate validity and legacy/modern fallback; status0 may leave stale value.");
        label(0x1001234cL, "casic_dispatch_signal_group_delay", "Constellation-specific group delay correction and validity.");
        label(0x1001d6b4L, "casic_configure_navigation_state_layout", "Position, optional velocity and previous position, common clock rate, compact constellation clock offsets.");
        label(0x100253e6L, "casic_propagate_navigation_state", "Save prior position when enabled; advance position and all five clock offsets with binary32 increments.");
        label(0x1000a1ecL, "casic_initialize_navigation_covariance", "Initial compact constellation state mapping and diagonal covariance from coarse solution. Rewinds state by one interval.");
        label(0x10025a5eL, "casic_plan_constellation_state_remap", "Plan retain/drop/reseed of five constellation clock states from observation presence and reference validity.");
        label(0x10025b5eL, "casic_apply_constellation_state_remap", "Preserve retained covariance principal submatrix; seed new clock biases and independent diagonal covariance.");
        label(0x1001da4cL, "casic_build_navigation_transition_matrix", "Identity, optional position-velocity integration and prior-position copy, shared clock-rate integration into offsets.");
        label(0x10008d58L, "casic_build_navigation_process_covariance", "Integrated process noise; clock block pointer bug at 0x10008ee2 overwrites first offset row and misses transpose.");
        label(0x10008cecL, "casic_propagate_navigation_covariance", "F P F-transpose times prior multiplier plus Q; asymmetric Q survives propagation.");
        label(0x100081ecL, "casic_select_acquisition_process_noise", "Motion noise by mode; clock offset and clock rate spectral densities both 0.001.");
        label(0x10008268L, "casic_select_tracking_process_noise", "Dynamic/mode-dependent motion noise, fixed clock densities 0.001.");
        label(0x1001d8c6L, "casic_sequential_navigation_kalman_update", "Sequential scalar conditioning; subtractive binary32 covariance, symmetrized with absolute diagonals; PSD not guaranteed.");
        label(0x10008ef4L, "casic_apply_navigation_state_correction", "Local-coordinate corrections transformed to ECEF; update velocity, position, previous position, common rate and active offsets.");
        label(0x100210caL, "casic_select_navigation_observations", "Elevation, flag mask 0x61==0x21, signal mask, quality threshold; no carrier validity check.");
        label(0x1001db58L, "casic_select_grouped_navigation_observations", "Groups admitted signal observations by satellite.");
        label(0x10025d0aL, "casic_group_observations_by_clock_state", "Groups selected observations by five constellation clock IDs.");
        label(0x1001d564L, "casic_build_navigation_measurement_jacobian", "Code and optional Doppler/TDCP rows. Previous-position TDCP Jacobian uses negative current LOS; no per-row phase provenance check.");
        label(0x100258d6L, "casic_inflate_measurement_variance", "Per scalar row max(configured floor, residual squared) times scale.");
        label(0x10008720L, "casic_update_navigation_filter_per_observation", "Reject row group for active absolute residual >1000; sequential update. Doppler-derived phase fallback admitted as independent scalar row.");
        mapPeripherals();
        println("CASIC_FIRMWARE_ANNOTATIONS_OK");
    }
}
