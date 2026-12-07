// Annotate a recognized CASIC navigation firmware build with verified timing and tracking symbols.
//@category CASIC
import java.security.MessageDigest;
import java.util.HexFormat;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;

/** Specimen-specific evidence labels, deliberately gated by the full decoded image hash. */
public class AnnotateCasicFirmware extends GhidraScript {
    private static final String HASH = "8888272500188ff9b7260a1cb05f9bc634018455821d0f827a41b13733a53ac9";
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
        label(0x1001375cL, "casic_estimate_oscillator_q31", "Stock oscillator frequency estimate; Q31 representation, not a physical noise measurement.");
        label(0x10013854L, "casic_align_rtc_epoch", "Separate RTC alignment and fine correction.");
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
        println("CASIC_FIRMWARE_ANNOTATIONS_OK");
    }
}
