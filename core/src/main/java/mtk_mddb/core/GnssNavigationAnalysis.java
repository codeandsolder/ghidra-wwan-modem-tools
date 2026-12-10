package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.ShortBuffer;
import java.util.ArrayList;
import java.util.List;

/** Recognizes packed soft-symbol deinterleaving and evidence for a resident navigation decoder. */
public final class GnssNavigationAnalysis {
    public record Deinterleaver(int codeWord, int inputDataWord, int outputDataWord,
            int channelOffset, int rows, int columns, int bitsPerSymbol, int channelStrideWords) {}
    public record DecoderCall(int callWord, int targetWord, int inputDataWord,
            int metricDataWord, int candidateSurvivorDataWord, int stateDataWord,
            int metricWords, int candidateSurvivorWords) {}
    public record Result(List<Deinterleaver> deinterleavers, List<DecoderCall> inferredDecoderCalls) {
        public Result {
            deinterleavers = List.copyOf(deinterleavers);
            inferredDecoderCalls = List.copyOf(inferredDecoderCalls);
        }
    }

    private GnssNavigationAnalysis() {}

    public static Result analyze(byte[] decoded, int base) {
        if ((decoded.length & 1) != 0 || base < 0 || base > 0xffff
                || decoded.length / 2 > 0x10000 - base) {
            throw new IllegalArgumentException("Invalid decoded GNSS DSP word extent");
        }
        var words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer();
        List<Deinterleaver> deinterleavers = new ArrayList<>();
        List<DecoderCall> candidates = new ArrayList<>();
        for (int i = 0; i < words.limit(); i++) {
            if (word(words, i) == 0x5e1b) {
                var match = matchDeinterleaver(words, base, i);
                if (match != null) {
                    deinterleavers.add(match);
                }
            }
            if (word(words, i) == 0x5e00) {
                var call = matchDecoder(words, base, i);
                if (call != null) {
                    candidates.add(call);
                }
            }
        }
        // Require independent call sites with the same workspace and resident service,
        // and a verified soft-symbol transpose in the image. No claim about ROM internals.
        var calls = deinterleavers.isEmpty() ? List.<DecoderCall>of() : candidates.stream()
            .filter(call -> candidates.stream().anyMatch(other -> other.callWord() != call.callWord()
                && other.targetWord() == call.targetWord() && other.inputDataWord() == call.inputDataWord()
                && other.stateDataWord() == call.stateDataWord()))
            .toList();
        return new Result(deinterleavers,calls);
    }

    private static Deinterleaver matchDeinterleaver(ShortBuffer words, int base, int start) {
        int source = word(words,start+1);
        int target = word(words,start+8);
        int channel = word(words,start+3)&0xff;
        int address = base+start;
        if (source < 0 || target < 0 || source > 0xffc4 || target > 0xffc4
                || !matches(words,start,0x5e1b,source,0x3f3c,0xe000|channel,0x87ab,
                0x581b,0x3700,0x5e1b,target,0x3f3c,0xe000|channel,0x87ab,0x585b,
                0x3300,0x1c22,0xdb87,0xdffc,0x210f,0x5ed8,0x5c1d,address+52,
                0x5860,0x5b45,0x5c07,address+45,0x9bc2,0xcf0c,0x5bfb,0x01e3,
                0x83b2,0x009b,0xc602,0xcc04,0x5025,0x008b,0xce04,0x42a4,0x81b3,
                0x1b62,0x008c,0x8de4,4,0x5025,0x009c,0x008a,0x1c22,0x008d,
                0x8de5,4,0x5025,0x009d,0x0088,0,0x4580)) {
            return null;
        }
        return new Deinterleaver(address,source,target,channel,8,30,4,60);
    }

    private static DecoderCall matchDecoder(ShortBuffer words, int base, int start) {
        int input = word(words,start+1);
        int metric = input+2;
        int survivor = metric+64;
        int state = survivor+128;
        int target = word(words,start+13);
        // The six-register ABI is tightly linked to the 64 metrics, 128-word
        // companion array, and three adjacent control words.
        if (input < 0 || state+2 > 0xffff || target < 0 || target >= base
                || !matches(words,start,0x5e00,input,0x5e01,state+1,0x5e02,state,
                    0x5e03,metric,0x5e04,survivor,0x5e05,state+2,0x41c0,target)) {
            return null;
        }
        return new DecoderCall(base+start+12,target,input,metric,survivor,state,64,128);
    }

    private static int word(ShortBuffer words,int index) {
        return index>=0 && index<words.limit()? Short.toUnsignedInt(words.get(index)) : -1;
    }

    private static boolean matches(ShortBuffer words,int index,int... pattern) {
        if (index < 0 || pattern.length > words.limit()-index) {
            return false;
        }
        for (int i=0;i<pattern.length;i++) {
            if (word(words,index+i)!=pattern[i]) {
                return false;
            }
        }
        return true;
    }
}
