package vnaolte.ghidra.unisoc;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Local constant-store recovery for the experimental XDSP layout.
 * Results describe candidate writes, not a final memory image or executed paths.
 * A wide word retains two logical register lanes; their physical layout is unknown.
 */
public final class XdspStaticStores {
    public static final int UNKNOWN = -1;
    private static final int MASK20 = 0xfffff;
    private static final int MASK16 = 0xffff;

    public enum Domain { PRIMARY, ALTERNATE }

    /** Repeat count is the raw operand/register value, not an iteration count. */
    public record Repeat(int siteWord, int rawCount, boolean registerCount, boolean flag, int step) {}

    /** A scalar has lane1=UNKNOWN. Wide lanes can independently be unknown. */
    public record Store(int siteWord, Domain domain, int address, boolean wide,
            int lane0, int lane1, Repeat repeat) {}

    private XdspStaticStores() {}

    public static List<Store> recover(XdspProgramImage image) {
        byte[] bytes = image.normalizedBytes();
        int count = bytes.length / 2;
        BitSet targets = new BitSet(count);
        for (var transfer : image.transfers()) {
            targets.set(transfer.targetWord());
        }
        var layout = XdspInstructionLayout.infer(image);
        for (var relative : layout.relativeTransfers()) {
            if (relative.evidence() == XdspInstructionLayout.TargetEvidence.IN_IMAGE) {
                targets.set(relative.targetWord());
            }
        }
        Map<Integer, XdspProgramImage.RepeatBlock> repeats = new HashMap<>();
        for (var repeat : image.repeatBlocks()) {
            repeats.put(repeat.siteWord(), repeat);
        }
        List<Store> result = new ArrayList<>();
        State state = new State();
        int site = 32;
        while (site < count) {
            if (targets.get(site)) {
                state.reset();
            }
            int op = word(bytes, site);
            int length = XdspProgramImage.instructionWords(op);
            if (site + length > count) {
                break;
            }
            var repeat = repeats.get(site);
            if (repeat != null) {
                int body = site + length;
                int bodyOp = word(bytes, body);
                int bodyLength = XdspProgramImage.instructionWords(bodyOp);
                // Only a single-store loop has a tractable state transition here.
                if (body == repeat.endWord() && !targets.get(body)
                        && body + bodyLength <= count) {
                    int rawCount = repeat.registerCount() ? state.r[repeat.countField()] : repeat.countField();
                    state.store(body, bodyOp, bodyLength == 2 ? word(bytes, body + 1) : 0,
                            new Repeat(site, rawCount, repeat.registerCount(), repeat.flag(),
                                    indirectStore(bodyOp) ? state.step[(bodyOp >>> 6) & 7] : 0), result);
                }
                int end = repeat.endWord();
                // A malformed repeat endpoint may point into a two-word operand.
                // Resume at the next inferred boundary rather than decoding data as code.
                site = layout.isOperand(end) ? end + 1
                        : end + XdspProgramImage.instructionWords(word(bytes, end));
                state.reset();
                continue;
            }
            state.accept(site, op, length == 2 ? word(bytes, site + 1) : 0, result);
            site += length;
        }
        return List.copyOf(result);
    }

    private static boolean indirectStore(int op) {
        return (op & 0xfe07) == 0xcc06 || (op & 0xfe07) == 0xce06;
    }

    private static int word(byte[] bytes, int site) {
        return Byte.toUnsignedInt(bytes[2 * site]) | Byte.toUnsignedInt(bytes[2 * site + 1]) << 8;
    }

    private static final class State {
        private final int[] r = new int[8];
        private final int[] a = new int[8];
        private final int[] step = new int[8];
        private final boolean[] zeroWide = new boolean[4];

        State() {
            reset();
        }

        void reset() {
            Arrays.fill(r, UNKNOWN);
            Arrays.fill(a, UNKNOWN);
            Arrays.fill(step, UNKNOWN);
            Arrays.fill(zeroWide, false);
        }

        private void advance(int addressRegister, int delta) {
            int old = a[addressRegister];
            int next = old + delta;
            a[addressRegister] = old == UNKNOWN || next < 0 || next > MASK16 ? UNKNOWN : next;
        }

        void accept(int site, int op, int extension, List<Store> result) {
            int low = op & 7;
            int mid = (op >>> 3) & 7;
            int high = (op >>> 6) & 7;
            if (store(site, op, extension, null, result)) {
                return;
            }
            if ((op & 0xff80) == 0x7000) {
                r[low] = ((op >>> 3) & 15) << 16 | extension;
            } else if ((op & 0xf800) == 0x7800) {
                int value = (op >>> 3) & 255;
                // Sign/zero extension of bit 7 has not been independently settled.
                r[low] = value < 128 ? value : UNKNOWN;
            } else if ((op & 0xfff8) == 0xa200) {
                a[low] = extension;
            } else if ((op & 0xfff8) == 0xa208) {
                step[low] = extension == 0 || extension == 1 ? extension : UNKNOWN;
            } else if ((op & 0xfe07) == 0xc807) {
                if (r[mid] == UNKNOWN) {
                    a[high] = UNKNOWN;
                } else {
                    advance(high, r[mid]);
                }
            } else if ((op & 0xfe08) == 0xc000) {
                advance(low, ((op >>> 4) & 31) - ((op & 0x100) != 0 ? 32 : 0));
            } else if ((op & 0xfe07) == 0x5806 && high != mid) {
                r[high] = r[mid];
            } else if ((op & 0xff00) == 0xc200 && (op & 0x18) == 0) {
                a[low] = r[(op >>> 5) & 7] <= MASK16 ? r[(op >>> 5) & 7] : UNKNOWN;
            } else if ((op & 0xff00) == 0xc300 && (op & 0x18) == 0) {
                r[(op >>> 5) & 7] = a[low];
            } else if ((op & 0xffc0) == 0x5b00 || (op & 0xffc0) == 0x5b40) {
                r[mid] = r[mid] == UNKNOWN || r[low] == UNKNOWN ? UNKNOWN
                        : ((op & 0x40) == 0 ? r[mid] & r[low] : r[mid] | r[low]) & MASK20;
            } else if ((op & 0xfff0) == 0x67e0) {
                int source = op & 3;
                int destination = (op >>> 2) & 3;
                zeroWide[destination] = source == destination
                        || (zeroWide[source] && zeroWide[destination]);
            } else if ((op & 0xfff8) == 0xa000 || (op & 0xfff8) == 0xa078) {
                r[low] = UNKNOWN;
            } else if ((op & 0xfff8) == 0xa080 || (op & 0xfff8) == 0xa0f8) {
                invalidateWide(low);
            } else if ((op & 0xfe07) == 0xc806 || (op & 0xfe07) == 0xca06) {
                if ((op & 0x200) == 0) {
                    r[mid] = UNKNOWN;
                } else {
                    invalidateWide(mid);
                }
                postmodify(high);
            } else if (op != 0xf13f) {
                // No propagation across unmodeled instructions, calls or control flow.
                reset();
            }
        }

        private void invalidateWide(int selector) {
            if (selector < 4) {
                zeroWide[selector] = false;
            } else {
                int pair = (selector - 4) * 2;
                r[pair] = UNKNOWN;
                r[pair + 1] = UNKNOWN;
            }
        }

        private void postmodify(int addressRegister) {
            if (step[addressRegister] == UNKNOWN) {
                a[addressRegister] = UNKNOWN;
            } else {
                advance(addressRegister, step[addressRegister]);
            }
        }

        boolean store(int site, int op, int extension, Repeat repeat, List<Store> result) {
            int family = op & 0xfff8;
            boolean indirect = indirectStore(op);
            boolean direct = family == 0xa100 || family == 0xa178
                    || family == 0xa180 || family == 0xa1f8;
            if (!indirect && !direct) {
                return false;
            }
            boolean wide = indirect ? (op & 0x200) != 0 : (op & 0x80) != 0;
            Domain domain = family == 0xa178 || family == 0xa1f8 ? Domain.ALTERNATE : Domain.PRIMARY;
            int addressRegister = (op >>> 6) & 7;
            int address = indirect ? a[addressRegister] : extension;
            int selector = indirect ? (op >>> 3) & 7 : op & 7;
            int lane0 = UNKNOWN;
            int lane1 = UNKNOWN;
            if (!wide) {
                lane0 = r[selector];
            } else if (selector >= 4) {
                int pair = 2 * (selector - 4);
                lane0 = r[pair];
                lane1 = r[pair + 1];
            } else if (zeroWide[selector]) {
                lane0 = 0;
                lane1 = 0;
            }
            if (address != UNKNOWN && (lane0 != UNKNOWN || lane1 != UNKNOWN)) {
                result.add(new Store(site, domain, address, wide, lane0, lane1, repeat));
            }
            if (indirect) {
                postmodify(addressRegister);
            }
            return true;
        }
    }
}
