import java.io.File;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.FileSystemProbeConflictResolver;
import mtk_mddb.ghidra.gnss.MtkGnssDspLoader;
import mtk_mddb.ghidra.gnss.MtkGnssLibraryFileSystem;

public class VerifyMtkGnssImport extends GhidraScript {
    private static final String SAT_REGISTER = "SAT";
    private static final String CODE_SPACE = "CODE";
    private static final String DATA_SPACE = "DATA";
    @Override protected void run() throws Exception {
        require(MtkGnssDspLoader.LANGUAGE.equals(currentProgram.getLanguageID().getIdAsString()), "language");
        var code = currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE);
        var data = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        var memory = currentProgram.getMemory();
        var start = code.getAddress(0x10000);
        require(start.getAddressableWordOffset() == 0x8000, "word address");
        require(memory.getShort(start) == (short) 0x4180, "decoded first instruction");
        require(memory.getBlock(start).getSize() == Files.size(Path.of(getScriptArgs()[1])) - 8, "code extent");
        require(memory.getBlock(data.getAddress(0)).getSize() == 0x20000, "data logical extent");
        require(!memory.getBlock(data.getAddress(0)).isInitialized(), "data is unknown");
        require(memory.getBlock(code.getAddress(0x246)) == null, "resident ROM must remain unmapped");
        require(currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(0x10008)), "entry vector");
        require(currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(0x1000c)), "dispatch entry");
        require(currentProgram.getListing().getInstructionAt(code.getAddress(0x10012)) != null, "body analysis");
        var listing = currentProgram.getListing();
        var delayedLong = listing.getInstructionAt(code.getAddress(2L * 0x8015));
        var delayedShort = listing.getInstructionAt(code.getAddress(2L * 0x8019));
        require(delayedLong != null && delayedLong.getDelaySlotDepth() > 0, "long delayed return");
        require(delayedShort != null && delayedShort.getDelaySlotDepth() > 0, "short delayed return");
        require(listing.getInstructionAt(code.getAddress(2L * 0x8016)).isInDelaySlot(), "two-word slot");
        require(listing.getInstructionAt(code.getAddress(2L * 0x801a)).isInDelaySlot(), "first single-word slot");
        require(listing.getInstructionAt(code.getAddress(2L * 0x801b)).isInDelaySlot(), "second single-word slot");
        require(Arrays.stream(delayedLong.getPcode()).anyMatch(op ->
            op.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE), "slot store included in return p-code");
        var converter = code.getAddress(2L * 0x801c);
        require(currentProgram.getSymbolTable().isExternalEntryPoint(converter), "known routine entry");
        require(currentProgram.getSymbolTable().getPrimarySymbol(converter).getName()
            .startsWith("gnss_hz_to_tuning_word"), "known routine label");
        verifyFrequencyConversion(converter);
        verifyRoutine(code.getAddress(2L * 0x802d), "common_frequency_correction");
        verifyRoutine(code.getAddress(2L * 0x8056), "divmod_1023");
        verifyRoutine(code.getAddress(2L * 0x806e), "divmod_20");
        verifyRoutine(code.getAddress(2L * 0x8086), "navigation_bit_alignment");
        verifyCommonCorrection();
        verifyBitPhase();
        verifyRoutine(code.getAddress(2L * 0x80f0), "capture_calibration");
        require("gnss_capture_filter_817b".equals(currentProgram.getSymbolTable().getPrimarySymbol(code.getAddress(2L * 0x817b))
            .getName()), "capture filter label");
        require(!currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(2L * 0x817b)),
            "filter is an internal block");
        verifyCaptureFilter();
        verifyCaptureCalibration();
        verifyPredicatedDelaySlots();
        verifyRoutine(code.getAddress(2L * 0x81e2), "carrier_nco_conversion");
        verifyRoutine(code.getAddress(2L * 0x81f7), "carrier_phase_integration");
        verifyRoutine(code.getAddress(2L * 0x8220), "code_doppler_correction");
        require(currentProgram.getSymbolTable().getPrimarySymbol(code.getAddress(2L * 0x8260)).getName()
            .startsWith("gnss_phase_discriminator"), "discriminator label");
        require(!currentProgram.getSymbolTable().isExternalEntryPoint(code.getAddress(2L * 0x8260)),
            "discriminator is internal");
        verifyRoutine(code.getAddress(2L * 0x82d4), "timing_output");
        verifyTimingOutput();
        verifyCarrierTracking();
        verifyFrontend(Integer.parseInt(getScriptArgs()[2]));
        verifyCorrelation(Integer.parseInt(getScriptArgs()[3]));
        File library = new File(getScriptArgs()[0]);
        byte[] expected = Files.readAllBytes(Path.of(getScriptArgs()[1]));
        var service = FileSystemService.getInstance();
        try (var ref = service.probeFileForFilesystem(service.getLocalFSRL(library), monitor,
                FileSystemProbeConflictResolver.CHOOSEFIRST)) {
            require(ref != null && ref.getFilesystem() instanceof MtkGnssLibraryFileSystem, "filesystem probe");
            var fs = ref.getFilesystem();
            var children = fs.getListing(null);
            require(children.size() == 2, "embedded image count");
            for (var child : children) {
                try (var provider = fs.getByteProvider(child, monitor)) {
                    require(Arrays.equals(expected, provider.readBytes(0, provider.length())), "embedded bytes");
                }
            }
        }
        println("MTK_GNSS_IMPORT_OK");
    }

    private void verifyFrequencyConversion(Address converter) throws Exception {
        var data = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        var mask = BigInteger.ONE.shiftLeft(40).subtract(BigInteger.ONE);
        // Nominal multiply mode; return through the Teak stack to word address 0x8000.
        for (long frequency : new long[] {0, 1, -1, 1000, -1000, 1023000,
                7164000, -7164000, 13188000, 32704000}) {
            var emu = new EmulatorHelper(currentProgram);
            try {
                for (String reg : new String[] {"SATA", "CMD", "CPC", "CCNTA", "CREP"}) {
                    emu.writeRegister(reg, BigInteger.ONE);
                }
                for (String reg : new String[] {SAT_REGISTER, "HWM", "PS0", "PS1", "P0E", "a1", "p0", "x0", "y0"}) {
                    emu.writeRegister(reg, BigInteger.ZERO);
                }
                emu.writeRegister("a0", BigInteger.valueOf(frequency).and(mask));
                emu.writeRegister("sp", BigInteger.valueOf(0x3f00));
                emu.writeMemory(data.getAddress(2L * 0x3f00), new byte[] {0, (byte) 0x80, 0, 0});
                emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(converter.getAddressableWordOffset()));
                for (int step = 0; step < 30 && emu.readRegister("pc").intValue() != 0x8000; step++) {
                    require(emu.step(monitor), "frequency emulator: " + emu.getLastError());
                }
                require(emu.readRegister("pc").intValue() == 0x8000, "frequency routine returned");
                long actual = emu.readRegister("a0").longValue();
                if ((actual & (1L << 39)) != 0) {
                    actual -= 1L << 40;
                }
                // Independent ideal scaling, and exact rounded fixed-point implementation.
                long ideal = Math.floorDiv(frequency * (1L << 22) + 500000, 1000000);
                long fixedPoint = (frequency * 0x431bde83L + (1L << 27)) >> 28;
                require(actual == ideal && actual == fixedPoint, "frequency conversion: " + frequency);
            } finally {
                emu.dispose();
            }
        }
    }

    private void verifyRoutine(Address address, String name) {
        require(currentProgram.getSymbolTable().isExternalEntryPoint(address), "routine entry: " + name);
        require(currentProgram.getSymbolTable().getPrimarySymbol(address).getName()
            .startsWith("gnss_" + name), "routine label: " + name);
    }

    private EmulatorHelper emulator(int entry) throws Exception {
        var emu = new EmulatorHelper(currentProgram);
        for (String reg : new String[]{"SATA", "CMD", "CPC", "CCNTA", "CREP"}) {
            emu.writeRegister(reg, BigInteger.ONE);
        }
        for (String reg : new String[]{SAT_REGISTER, "HWM", "PS0", "PS1", "P0E", "a0", "a1",
                "p0", "x0", "y0", "PAGE", "BCN", "LP"}) {
            emu.writeRegister(reg, BigInteger.ZERO);
        }
        emu.writeRegister("sp", BigInteger.valueOf(0x3f00));
        putPair(emu, 0x3f00, 0x80000000);
        emu.writeRegister(emu.getPCRegister(), BigInteger.valueOf(entry));
        return emu;
    }

    private void execute(EmulatorHelper emu) throws Exception {
        for (int step = 0; step < 2000 && emu.readRegister("pc").intValue() != 0x8000; step++) {
            require(emu.step(monitor), "emulator: " + emu.getLastError());
        }
        require(emu.readRegister("pc").intValue() == 0x8000, "routine returned");
    }

    private void put(EmulatorHelper emu, int address, int value) throws Exception {
        var data = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        emu.writeMemory(data.getAddress(2L * address), new byte[]{(byte) value, (byte) (value >>> 8)});
    }

    private void putPair(EmulatorHelper emu, int address, int value) throws Exception {
        put(emu, address, value >>> 16);
        put(emu, address + 1, value);
    }

    private int get(EmulatorHelper emu, int address) throws Exception {
        var data = currentProgram.getAddressFactory().getAddressSpace(DATA_SPACE);
        byte[] bytes = emu.readMemory(data.getAddress(2L * address), 2);
        return Byte.toUnsignedInt(bytes[0]) | (Byte.toUnsignedInt(bytes[1]) << 8);
    }

    private void verifyPredicatedDelaySlots() throws Exception {
        var code = currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE);
        for (int i = 0; i < 4; i++) {
            int entry = 0x81d6 + 3 * i;
            disassemble(code.getAddress(2L * entry));
            for (int carry = 0; carry <= 1; carry++) {
                var emu = emulator(entry);
                try {
                    emu.writeRegister("a0", BigInteger.valueOf(2));
                    emu.writeRegister("sv", BigInteger.ONE);
                    emu.writeRegister("C", BigInteger.valueOf(carry));
                    execute(emu);
                    int expected = carry == 0 ? 2 : i < 2 ? 3 : 4;
                    require(emu.readRegister("a0").intValue() == expected, "predicated slot result");
                    require(emu.readRegister("sp").intValue() == 0x3f02, "return consumes one frame");
                } finally {
                    emu.dispose();
                }
            }
        }
    }

    private void verifyFrontend(int base) throws Exception {
        var code = currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE);
        verifyRoutine(code.getAddress(2L * base), "indirect_read_16");
        verifyRoutine(code.getAddress(2L * (base + 13)), "indirect_write_16");
        verifyRoutine(code.getAddress(2L * (base + 24)), "indirect_read_32");
        verifyRoutine(code.getAddress(2L * (base + 40)), "indirect_write_32");
        verifyIndirectPorts(base);
        int selector = base + 78;
        verifyRoutine(code.getAddress(2L * selector), "result_selector");
        for (int group = 0; group < 7; group++) {
            for (int tap = 0; tap < 7; tap++) {
                var emu = emulator(selector);
                try {
                    put(emu, 0, group);
                    emu.writeRegister("r2", BigInteger.valueOf(tap));
                    execute(emu);
                    int expected = (Math.max(group - 2, 0) * 6 + group + tap) << 8;
                    if (group == 4) {
                        expected = switch (tap) {
                            case 2 -> 0xc00;
                            case 3 -> 0xb00;
                            case 5 -> 0xf00;
                            case 6 -> 0xe00;
                            default -> expected;
                        };
                    }
                    require(emu.readRegister("a0").intValue() == expected, "result selector");
                } finally {
                    emu.dispose();
                }
            }
        }
        int vote = selector + 39;
        Address voteAddress = code.getAddress(2L * vote);
        require(currentProgram.getSymbolTable().getPrimarySymbol(voteAddress).getName()
            .startsWith("gnss_frontend_histogram_vote_"), "histogram label");
        require(!currentProgram.getSymbolTable().isExternalEntryPoint(voteAddress), "histogram internal block");
        disassemble(voteAddress);
        verifyHistogramVote(vote);
    }

    private void verifyIndirectPorts(int base) throws Exception {
        for (int entry : new int[]{base, base + 13, base + 24, base + 40}) {
            boolean wide = entry >= base + 24;
            boolean reading = entry == base || entry == base + 24;
            int busy = wide ? 1 : 16;
            for (int status : new int[]{0, busy, wide ? 16 : 1}) {
                var emu = emulator(entry);
                try {
                    emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                    emu.writeRegister("a0", BigInteger.valueOf(0x35));
                    emu.writeRegister("r0", BigInteger.valueOf(0x1234));
                    emu.writeRegister("r1", BigInteger.valueOf(0x5678));
                    put(emu, 0x4900, status);
                    put(emu, 0x4903, 0xabcd);
                    put(emu, 0x4993, 0x789a);
                    put(emu, 0x4994, 0xbcde);
                    put(emu, 0x64, 0x20);
                    execute(emu);
                    require(get(emu, 0x64) == (status == busy ? 0x24 : 0x20), "busy timeout fault");
                    if (wide) {
                        require(get(emu, 0x4990) == ((reading ? 0xb000 : 0xa000) | 0x35), "wide command");
                        if (reading) {
                            require(emu.readRegister("r0").intValue() == 0x789a
                                && emu.readRegister("r1").intValue() == 0xbcde, "wide read result");
                            require(get(emu, 0x4992) == 0, "wide read trigger");
                        } else {
                            require(get(emu, 0x4991) == 0x1234 && get(emu, 0x4992) == 0x5678, "wide write data");
                        }
                    } else {
                        require(get(emu, 0x4901) == ((reading ? 0x9500 : 0x8500) | 0x35), "narrow command");
                        if (reading) {
                            require(get(emu, 0x4902) == 0
                                && emu.readRegister("r0").intValue() == 0xabcd, "narrow read result");
                        } else {
                            require(get(emu, 0x4902) == 0x1234, "narrow write data");
                        }
                    }
                } finally {
                    emu.dispose();
                }
            }
        }
    }

    private void verifyHistogramVote(int entry) throws Exception {
        for (int sum : new int[]{0, 5800, 5900, 6000, 6100, 6200, 10000}) {
            for (int other : new int[]{0, 409, 410}) {
                for (int gate : new int[]{0, 1}) {
                    var emu = emulator(entry);
                    try {
                        emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                        emu.writeRegister("r2", BigInteger.valueOf(gate));
                        emu.writeRegister("b0", BigInteger.valueOf(0x12345678));
                        put(emu, 0xa6, 6000);
                        put(emu, 0xa7, 100);
                        put(emu, 0xa8, 200);
                        put(emu, 0xae, 409);
                        putPair(emu, 0xac, 0x98765432);
                        int[] selected = {0x50e1, 0x50e2, 0x50e5, 0x50e6};
                        int[] complement = {0x50e0, 0x50e3, 0x50e4, 0x50e7};
                        for (int i = 0; i < 4; i++) {
                            put(emu, selected[i], (sum+i)/4);
                            put(emu, complement[i], (other+i)/4);
                        }
                        execute(emu);
                        int expected = (sum <= 5900 ? 1 : 0) + (sum <= 5800 ? 1 : 0)
                            - (sum >= 6100 ? 1 : 0) - (sum >= 6200 ? 1 : 0);
                        int epoch = expected >= 0 ? 0x12345678 : 0x98765432;
                        if (expected < 0 && gate != 0 && other > 409) {
                            expected = 0;
                        }
                        require(emu.readRegister("a0").shortValue() == expected, "histogram feedback vote");
                        require(pair(emu,0xac) == epoch, "histogram epoch update");
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyCorrelation(int base) throws Exception {
        var code = currentProgram.getAddressFactory().getAddressSpace(CODE_SPACE);
        verifyRoutine(code.getAddress(2L * base), "correlation_blend");
        verifyCorrelationBlend(base);
        int peak = base + 21;
        Address peakAddress = code.getAddress(2L * peak);
        require(currentProgram.getSymbolTable().getPrimarySymbol(peakAddress).getName()
            .startsWith("gnss_correlation_peak_correction_"), "peak correction label");
        require(!currentProgram.getSymbolTable().isExternalEntryPoint(peakAddress), "peak is internal");
        disassemble(peakAddress);
        verifyPeakCorrection(peak);
        int deinterleave = peak + 67;
        verifyRoutine(code.getAddress(2L * deinterleave), "inav_deinterleave");
        verifyDeinterleave(deinterleave);
    }

    private void verifyCorrelationBlend(int entry) throws Exception {
        for (int flags : new int[]{0, 32}) {
            int denominator = flags == 0 ? 512 : 1024;
            for (int mode : new int[]{0, 128}) {
                for (int phase : new int[]{-1, 0, 1, 255, 511, 513, 1024, 2048}) {
                    for (int value : new int[]{-12001, 12001}) {
                        var emu = emulator(entry);
                        try {
                            emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                            emu.writeRegister("a0", BigInteger.valueOf(value));
                            emu.writeRegister("y0", BigInteger.valueOf(4001));
                            put(emu, 4, flags);
                            put(emu, 0x25, mode);
                            put(emu, 0xc, phase);
                            execute(emu);
                            int y = mode == 0 ? 4001 : value - 4001;
                            int weight = Math.abs(denominator - phase) - denominator;
                            int expected = value + Math.floorDiv(weight*y,denominator);
                            require(emu.readRegister("a0").intValue() == expected, "correlation blend");
                        } finally {
                            emu.dispose();
                        }
                    }
                }
            }
        }
    }

    private void verifyPeakCorrection(int entry) throws Exception {
        for (int center : new int[]{0, 900, 1500, 2200}) {
            for (int peak = 0; peak < 7; peak++) {
                for (int background : new int[]{0, 995}) {
                    var emu = emulator(entry);
                    try {
                        emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                        put(emu, 0x85, 0);
                        put(emu, 0x8a, background);
                        put(emu, 0x12, 200);
                        put(emu, 0x87, 1000);
                        put(emu, 0x56, 1);
                        for (int i = 0; i < 7; i++) {
                            put(emu, 0x9f6+i,i==3?center:i==peak?1000:10);
                        }
                        int repeat = 0;
                        for (int i=0;i<120 && emu.readRegister("pc").intValue()!=0x8000;i++) {
                            int pc=emu.readRegister("pc").intValue();
                            require(emu.step(monitor), "peak emulator: " + emu.getLastError());
                            if (pc == entry+12) {
                                repeat++;
                                if (repeat < 7) {
                                    emu.writeRegister("pc",BigInteger.valueOf(entry+11));
                                }
                            }
                        }
                        require(emu.readRegister("pc").intValue()==0x8000, "peak returned");
                        boolean accepted = Math.abs(peak-3)<=2 && peak!=3 && background<=994 && center<=2000;
                        if (Math.abs(peak-3)==1) {
                            accepted &= 990 > (center>>2);
                        }
                        require(get(emu,0x87)==1000+(accepted?(peak-3)*100:0), "peak phase correction");
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private void verifyDeinterleave(int entry) throws Exception {
        for (int channel : new int[]{0, 1, 7}) {
            var emu = emulator(entry);
            try {
                emu.writeRegister(SAT_REGISTER,BigInteger.ONE);
                for (String reg : new String[]{"mod2","cfgi","cfgj","EPI","EPJ"}) {
                    emu.writeRegister(reg,BigInteger.ZERO);
                }
                put(emu,0x1a,channel);
                int[] input = new int[240];
                var random = new java.util.Random(17L+channel);
                for (int i=0;i<input.length;i++) {
                    input[i]=random.nextInt(16);
                }
                for (int i=0;i<60;i++) {
                    int word=0;
                    for (int j=0;j<4;j++) {
                        word=(word<<4)|input[4*i+j];
                    }
                    put(emu,0x3193+60*channel+i,word);
                    put(emu,0x3427+60*channel+i,0);
                }
                int inner=0;
                int outer=0;
                for (int i=0;i<20000 && emu.readRegister("pc").intValue()!=0x8000;i++) {
                    int pc=emu.readRegister("pc").intValue();
                    require(emu.step(monitor),"deinterleave emulator: "+emu.getLastError());
                    if (pc==entry+45) {
                        inner++;
                        if (inner<8) {
                            emu.writeRegister("pc",BigInteger.valueOf(entry+25));
                        }
                    }
                    if (pc==entry+52) {
                        outer++;
                        if (outer<30) {
                            emu.writeRegister("pc",BigInteger.valueOf(entry+21));
                            inner=0;
                        }
                    }
                }
                require(emu.readRegister("pc").intValue()==0x8000,"deinterleaver returned");
                for (int i=0;i<240;i++) {
                    int word=get(emu,0x3427+60*channel+i/4);
                    int actual=(word>>>(12-4*(i%4)))&15;
                    require(actual==input[i%8*30+i/8],"deinterleaved symbol order");
                }
            } finally {
                emu.dispose();
            }
        }
    }

    private void verifyCarrierTracking() throws Exception {
        for (int flags : new int[]{0, 16}) {
            long coefficient = flags == 0 ? 33318534L : 15061803L;
            for (int frequency : new int[]{-100000000, -65536, -1, 0, 1, 65536, 100000000}) {
                var emu = emulator(0x81e2);
                try {
                    put(emu, 4, flags);
                    emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                    emu.writeRegister("a0", BigInteger.valueOf(frequency).and(BigInteger.ONE.shiftLeft(40).subtract(BigInteger.ONE)));
                    execute(emu);
                    long expected = (frequency * coefficient + (1L << 31)) >> 32 << 8;
                    require(emu.readRegister("a0").intValue() == expected, "carrier tuning conversion");
                } finally {
                    emu.dispose();
                }
            }
            for (long phase : new long[]{0L, 0x12345678fffffff0L, -15L, Long.MAX_VALUE}) {
                for (int tuning : new int[]{-100000000, -1, 1, 100000000}) {
                    var emu = emulator(0x81f7);
                    try {
                        emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                        emu.writeRegister("r7", BigInteger.valueOf(0x6000));
                        put(emu, 4, flags);
                        put(emu, 0x29, 0);
                        put(emu, 0x2f, 20);
                        putPair(emu, 0x6010, tuning);
                        for (int j = 0; j < 4; j++) {
                            put(emu, 0x13 + j, (int) (phase >>> (48 - 16 * j)));
                        }
                        execute(emu);
                        long actual = 0;
                        for (int j = 0; j < 4; j++) {
                            actual = (actual << 16) | get(emu, 0x13 + j);
                        }
                        long expected = phase - (long) tuning * 20 * (flags == 0 ? 33 : 73);
                        require(actual == expected, "carrier accumulated phase");
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
        verifyCodeDoppler();
    }

    private void verifyCodeDoppler() throws Exception {
        for (int flags : new int[]{0, 16, 32}) {
            for (int frequency : new int[]{-65536000, -65536, 0, 65536, 65536000}) {
                var emu = emulator(0x8220);
                try {
                    emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                    emu.writeRegister("r1", BigInteger.valueOf(flags));
                    emu.writeRegister("a0", BigInteger.valueOf(frequency).and(BigInteger.ONE.shiftLeft(40).subtract(BigInteger.ONE)));
                    emu.writeRegister("a1", BigInteger.valueOf(20));
                    put(emu, 3, 8);
                    putPair(emu, 0xc8, 0);
                    execute(emu);
                    double ratio = flags == 0 ? 1540.0 : flags == 16 ? 1602000.0 / 511.0 : 763.0;
                    long expected = Math.round(frequency * 20 / (1000 * ratio));
                    require(Math.abs(emu.readRegister("a0").intValue() - expected) <= 1, "code Doppler correction");
                } finally {
                    emu.dispose();
                }
            }
        }
    }

    private void verifyCommonCorrection() throws Exception {
        for (int mode = 0; mode < 8; mode++) {
            for (int integer : new int[]{-1000, -1, 0, 1000}) {
                int fraction = 32768;
                var emu = emulator(0x802d);
                try {
                    put(emu, 0xf8, mode);
                    putPair(emu, 0x93, integer);
                    put(emu, 0x95, fraction);
                    execute(emu);
                    int shift = mode == 0 || mode == 3 || mode == 4 ? 26 : 24;
                    long x = ((long) integer << 13) + (fraction >> 3);
                    int expected = (int) -((x * 34360 + (1L << (shift - 1))) >> shift);
                    require(((get(emu, 0x50bb) << 16) | get(emu, 0x50bc)) == expected,
                        "common correction mode " + mode);
                } finally {
                    emu.dispose();
                }
            }
        }
    }

    private void verifyBitPhase() throws Exception {
        // Match first logical context; the implicit BKREP backedge is not modeled yet.
        for (int chips : new int[]{1023, 511}) {
            int epochs = chips == 1023 ? 1500 : 1000;
            int id = chips == 1023 ? 0x105 : 5;
            for (int period : new int[]{10, 20}) {
                for (int chipA : new int[]{0, chips / 2, chips / 2 + 1, chips * epochs - 1}) {
                    var emu = emulator(0x8086);
                    try {
                        emu.writeRegister("r5", BigInteger.valueOf(id));
                        emu.writeRegister("r7", BigInteger.valueOf(0x600));
                        put(emu, 0x90a2, id);
                        put(emu, 0x90a9, 2500);
                        put(emu, 0x90a7, 8);
                        put(emu, 0x9004, (chips == 1023 ? 1 : 0) | (period == 10 ? 16 : 0));
                        putPair(emu, 0x90b0, chipA);
                        putPair(emu, 0x90a0, 20);
                        putPair(emu, 0x605, 1);
                        putPair(emu, 0x601, 3);
                        put(emu, 0x60c, 0xdead);
                        execute(emu);
                        int q = (Math.floorMod(chipA - 1, chips * epochs) + chips / 2) / chips;
                        require(get(emu, 0x60c) == Math.floorMod(17 - q, period),
                            "navigation bit phase " + chips + "/" + period);
                    } finally {
                        emu.dispose();
                    }
                }
            }
        }
    }

    private static long rounded(long value, int shift) {
        return (value + (1L << (shift - 1))) >> shift;
    }

    private int pair(EmulatorHelper emu, int address) throws Exception {
        return (get(emu, address) << 16) | get(emu, address + 1);
    }

    private void verifyCaptureFilter() throws Exception {
        int[][] gains = {{0x40e4,21,0x4082,19},{0x491c,22,0x51bd,21},
            {0x524e,23,0x677e,23},{0x5c9e,24,0x417d,24},{0x6832,25,0x52dd,26},
            {0x3a9b,25,0x68d6,28},{0x41eb,26,0x424f,29}};
        for (int index = 0; index < gains.length; index++) {
            for (int count : new int[]{49999,50001}) {
                var emu = emulator(0x8138);
                try {
                    emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                    emu.writeRegister("r0", BigInteger.valueOf(0x5053));
                    put(emu, 0x5053, 1 | (count >>> 15 << 1));
                    put(emu, 0x5054, ((count & 0x7fff) << 1) | 1);
                    put(emu, 0xa0, 2);
                    put(emu, 0x9c, index);
                    int position = 50000 << 14;
                    int rate = count == 49999 ? -1000 : 1000;
                    putPair(emu, 0x79, position);
                    putPair(emu, 0x7b, rate);
                    execute(emu);
                    long predicted = position + rounded(rate * 16777L, 24);
                    long error = ((long) count << 14) - predicted;
                    int[] gain = gains[index];
                    require(pair(emu, 0x99) == (count << 16), "primary capture");
                    require(get(emu, 0x5053) == 0x4000, "capture acknowledgement");
                    require(pair(emu, 0x79) == predicted + rounded(error * gain[0], gain[1]),
                        "capture position " + index);
                    require(pair(emu, 0x7b) == rate + rounded(error * gain[2], gain[3]),
                        "capture rate " + index);
                } finally {
                    emu.dispose();
                }
            }
        }
        for (int count : new int[]{0,1,32767,32768,65535}) {
            var emu = emulator(0x8138);
            try {
                emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                emu.writeRegister("r0", BigInteger.valueOf(0x5073));
                put(emu, 0x5073, 1 | (count >>> 15 << 1));
                put(emu, 0x5074, ((count & 0x7fff) << 1) | 1);
                put(emu, 0xa1, 15);
                execute(emu);
                require(pair(emu, 0x9e) == (count << 16), "secondary capture");
                require(get(emu, 0x5073) == 0x4000, "secondary acknowledgement");
            } finally {
                emu.dispose();
            }
        }
    }

    private void verifyCaptureCalibration() throws Exception {
        for (int count : new int[]{47000,48000,49999,50000,51187,51188,53000}) {
            for (int flag : new int[]{0,1}) {
                var emu = emulator(0x80f0);
                try {
                    emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
                    putPair(emu, 0x82, 48000 << 16);
                    putPair(emu, 0x84, -4000);
                    putPair(emu, 0x86, 50000 << 16);
                    putPair(emu, 0x88, 0);
                    putPair(emu, 0x8a, 52000 << 16);
                    putPair(emu, 0x8c, 8000);
                    putPair(emu, 0x99, count << 16);
                    putPair(emu, 0x79, 50500 << 14);
                    put(emu, 0x9d, flag);
                    execute(emu);
                    int used = flag != 0 || count >= 51188 ? 50500 : count;
                    int expected = (used - 50000) * (used >= 50000 ? 4 : 2);
                    require(Math.abs(emu.readRegister("a0").intValue() - expected) <= 1,
                        "capture calibration " + count + "/" + flag);
                } finally {
                    emu.dispose();
                }
            }
        }
    }

    private void verifyTimingOutput() throws Exception {
        for (int period : new int[]{16368, 16548, 32736}) {
            for (int width : new int[]{0, 1, 100, 999}) {
                for (int phase : new int[]{0, 1, 0x7fff, 0xffff, 0x1ffff}) {
                    for (int slot = 0; slot < 3; slot++) {
                        checkTimingOutput(period, width, phase, slot);
                    }
                }
            }
        }
    }

    private void checkTimingOutput(int period, int width, int phase, int slot) throws Exception {
        var emu = emulator(0x82d4);
        try {
            emu.writeRegister(SAT_REGISTER, BigInteger.ONE);
            emu.writeRegister("S", BigInteger.ZERO);
            int epoch = 0x123456;
            int mode = slot & 1;
            putPair(emu, 2, epoch + slot);
            put(emu, 0x5026, period - 1);
            int epochAdjustment = width == 999 ? 1 : 0;
            putLittlePair(emu, 0xc34, epoch + epochAdjustment);
            putLittlePair(emu, 0xc36, epoch + epochAdjustment + 1);
            put(emu, 0xc38, width);
            put(emu, 0xc39, mode);
            putLittlePair(emu, 0xc3a, phase);
            putLittlePair(emu, 0xc3c, phase + 1);
            for (int i = 0; i < 4; i++) {
                put(emu, 0x5040 + i, 0x1234 + i);
            }
            execute(emu);
            if (slot == 2) {
                for (int i = 0; i < 4; i++) {
                    require(get(emu, 0x5040 + i) == 0x1234 + i, "unmatched epoch leaves hardware unchanged");
                }
            } else {
                int triple = 3 * period;
                int effectiveWidth = width == 999 ? 1 : width;
                int effectiveMode = width == 999 ? 1 : mode;
                long offset = (long) (phase + slot) * ((triple + 2) / 4) / 32768;
                long duration = effectiveWidth == 0 ? triple / 4 - 1
                    : 2L * (triple & 0xffff) * effectiveWidth - 1;
                require(get(emu, 0x5040) == (0x9234 | (effectiveMode << 14) | (int) (offset >>> 16)),
                    "timing output control and high offset");
                require(get(emu, 0x5041) == (offset & 0xffff), "timing output low offset");
                require(get(emu, 0x5042) == duration >>> 16, "timing output high duration");
                require(get(emu, 0x5043) == (duration & 0xffff), "timing output low duration");
            }
        } finally {
            emu.dispose();
        }
    }

    private void putLittlePair(EmulatorHelper emu, int address, int value) throws Exception {
        put(emu, address, value);
        put(emu, address + 1, value >>> 16);
    }

    private static void require(boolean condition, String detail) {
        if (!condition) {
            throw new IllegalStateException("GNSS import verification failed: " + detail);
        }
    }
}
