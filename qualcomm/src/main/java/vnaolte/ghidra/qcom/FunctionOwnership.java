package vnaolte.ghidra.qcom;

/**
 * Multi-source propagation over decoded non-call control-flow edges.
 * Existing ownership is immutable. Unowned nodes reached by different
 * functions become ambiguous, and ambiguity propagates downstream.
 */
public final class FunctionOwnership {
    public static final int UNREACHED = 0;
    public static final int AMBIGUOUS = -1;

    private FunctionOwnership() {}

    public static int[] propagate(int[] fixed, int[][] successors, Runnable checkCancelled) {
        if (fixed.length != successors.length) {
            throw new IllegalArgumentException("Graph and ownership dimensions differ");
        }
        int[] owners = fixed.clone();
        int[] queue = new int[Math.multiplyExact(fixed.length, 2)];
        int head = 0;
        int tail = 0;
        for (int i = 0; i < fixed.length; i++) {
            if (fixed[i] < 0) {
                throw new IllegalArgumentException("Fixed ownership must be nonnegative");
            }
            if (fixed[i] != UNREACHED) {
                queue[tail] = i;
                tail++;
            }
        }
        while (head < tail) {
            checkCancelled.run();
            int node = queue[head];
            head++;
            int owner = owners[node];
            for (int next : successors[node]) {
                if (next < 0 || next >= fixed.length) {
                    throw new IllegalArgumentException("Invalid successor index");
                }
                if (fixed[next] != UNREACHED || owners[next] == owner
                        || owners[next] == AMBIGUOUS) {
                    continue;
                }
                owners[next] = owners[next] == UNREACHED ? owner : AMBIGUOUS;
                queue[tail] = next;
                tail++;
            }
        }
        return owners;
    }
}
