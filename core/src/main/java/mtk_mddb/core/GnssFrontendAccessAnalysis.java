package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ShortBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Recovers indirect register protocols and indexed receiver-result selectors. */
public final class GnssFrontendAccessAnalysis {
    public record BusyPoll(int codeWord, int statusDataWord, int busyMask, int timeoutIterations,
            int faultDataWord, int faultMask) {}
    public record IndirectPort(int readCodeWord, int writeCodeWord, BusyPoll poll,
            int commandDataWord, int readPrefix, int writePrefix,
            int readTriggerDataWord, List<Integer> readDataWords, List<Integer> writeDataWords) {
        public IndirectPort {
            readDataWords = List.copyOf(readDataWords);
            writeDataWords = List.copyOf(writeDataWords);
        }
    }
    public record Selector(int codeWord, int groupOffset, int selectorDataWord, boolean groupFourRemap,
            List<Integer> callSites) {
        public Selector {
            callSites = List.copyOf(callSites);
        }
    }
    public record Result(List<IndirectPort> indirectPorts, List<Selector> selectors) {
        public Result {
            indirectPorts = List.copyOf(indirectPorts);
            selectors = List.copyOf(selectors);
        }
    }

    private static final int CALL = 0x41c0;
    private static final int RETURN = 0x4580;
    private static final int PUSH_A1L = 0x5e5b;
    private static final int MOV_IMM_A1L = 0x5e1b;

    private GnssFrontendAccessAnalysis() {}

    public static Result analyze(byte[] decoded, int base) {
        if ((decoded.length & 1) != 0 || base < 0 || base > 0xffff
                || decoded.length / 2 > 0x10000 - base) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        var words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
        List<IndirectPort> ports = new ArrayList<>();
        List<Selector> selectors = new ArrayList<>();
        int nextSelector = 0;
        for (int i = 0; i < words.limit(); i++) {
            if (word(words, i) == CALL) {
                IndirectPort port = matchPort(words, base, i);
                if (port != null) {
                    ports.add(port);
                }
            }
            if (i >= nextSelector && (word(words, i) & 0xff00) == 0x7200) {
                Selector selector = matchSelector(words, base, i);
                if (selector != null) {
                    selectors.add(selector);
                    // Do not separately recognize the fallback inside a remapped routine.
                    nextSelector = i + (selector.groupFourRemap() ? 33 : 10);
                }
            }
        }
        return new Result(ports, selectors);
    }

    private static IndirectPort matchPort(ShortBuffer words, int base, int start) {
        int command = word(words, start + 3);
        int wait = word(words, start + 1);
        if (command < 0x4000 || command >= 0x7ffc || wait < base) {
            return null;
        }
        if (matches(words, start, CALL,wait,0x5e02,command,0x80c0,0x9500,0x1b4a,0x6760,
                0x1b4a,CALL,wait,0x1c02,RETURN,
                CALL,wait,0x5e01,command,0x80c0,0x8500,0x1b49,0x1801,CALL,wait,RETURN)) {
            BusyPoll poll = matchPoll(words, base, wait);
            return poll == null ? null : new IndirectPort(base + start, base + start + 13, poll,
                command,0x9500,0x8500,command + 1,List.of(command + 2),List.of(command + 1));
        }
        if (matches(words, start, CALL,wait,0x5e02,command,0x80c0,0xb000,0x1b4a,0x008a,
                0x6760,0x1b4a,CALL,wait,0x1c0a,0x0000,0x1c22,RETURN,
                CALL,wait,0x5e02,command,0x80c0,0xa000,0x1b4a,0x180a,0x1822,CALL,wait,RETURN)) {
            BusyPoll poll = matchPoll(words, base, wait);
            return poll == null ? null : new IndirectPort(base + start, base + start + 16, poll,
                command,0xb000,0xa000,command + 2,List.of(command + 3,command + 4),
                List.of(command + 1,command + 2));
        }
        return null;
    }

    private static BusyPoll matchPoll(ShortBuffer words, int base, int address) {
        int p = address - base;
        int mask = word(words, p + 2);
        if (mask <= 0 || Integer.bitCount(mask) != 1 || !matches(words, p, PUSH_A1L,MOV_IMM_A1L,mask)) {
            return null;
        }
        p += 3;
        // A second mask-specific entry can branch over another entry to the shared loop.
        if (word(words, p) == 0x5030 && matches(words, p + 1, PUSH_A1L,MOV_IMM_A1L,word(words,p+3))) {
            p += 4;
        }
        int status = word(words, p + 4);
        int timeout = word(words, p + 9);
        int fault = word(words, p + 12);
        int faultMask = word(words, p + 14);
        if (status < 0x4000 || status >= 0x8000 || timeout <= 0 || fault < 0 || faultMask <= 0
                || !matches(words, p, 0x5e41,0x5e5a,0x6760,0x5e01,status,0x8b81,0x5082,0x67d0,
                    0x8cc0,timeout,0x5785,0x5e01,fault,0x80e1,faultMask,0x5e7a,0x5e61,0x5e7b,RETURN)) {
            return null;
        }
        return new BusyPoll(address,status,mask,timeout,fault,faultMask);
    }

    private static Selector matchSelector(ShortBuffer words, int base, int start) {
        int group = word(words, start) & 0xff;
        boolean remapped = matches(words, start, 0x7200 | group,0xcc04,0x5152,0x5e18,0x0c00,
            0x8de2,0x0002,0x5181,0x5e18,0x0b00,0x8de2,0x0003,0x5131,0x5e18,
            0x0f00,0x8de2,0x0005,0x50e1,0x5e18,0x0e00,0x8de2,0x0006,0x5091);
        int body = start + (remapped ? 23 : 0);
        if (!matches(words, body, 0x7200 | group,0xce02,0x6766,0x58fa,0x0806,
                0x5b0b,0x86a2,0xa600 | group,0x9b48,RETURN)) {
            return null;
        }
        int address = base + start;
        Set<Integer> targets = new HashSet<>();
        targets.add(address);
        for (int i = 0; i < words.limit(); i++) {
            if (matches(words,i,CALL,address,RETURN)) {
                targets.add(base + i);
            }
        }
        List<Integer> callers = new ArrayList<>();
        int selectorRegister = -1;
        for (int i = 0; i < words.limit(); i++) {
            if (word(words,i) != CALL || !targets.contains(word(words,i+1))) {
                continue;
            }
            int register = word(words,i+3);
            if (register >= 0x5000 && register < 0x5200
                    && matches(words,i+2,0x5e03,register,0x1b43)) {
                if (selectorRegister != -1 && selectorRegister != register) {
                    return null;
                }
                selectorRegister = register;
                callers.add(base + i);
            }
        }
        return callers.isEmpty() ? null : new Selector(address,group,selectorRegister,remapped,callers);
    }

    private static int word(ShortBuffer words, int index) {
        return index >= 0 && index < words.limit() ? Short.toUnsignedInt(words.get(index)) : -1;
    }

    private static boolean matches(ShortBuffer words, int index, int... pattern) {
        for (int i = 0; i < pattern.length; i++) {
            if (word(words,index+i) != pattern[i]) {
                return false;
            }
        }
        return true;
    }
}
