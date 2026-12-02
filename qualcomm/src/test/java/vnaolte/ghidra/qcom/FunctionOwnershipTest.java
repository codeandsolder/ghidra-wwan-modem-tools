package vnaolte.ghidra.qcom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

final class FunctionOwnershipTest {
    @Test
    void ambiguousSharedTailPropagatesWithoutCrossingFixedOwners() {
        int[] fixed = {1, 2, 0, 0, 0, 3, 0, 0};
        int[][] graph = {{2}, {3}, {4}, {4}, {5, 6}, {7}, {4}, {}};
        assertArrayEquals(new int[] {1, 2, 1, 2, -1, 3, -1, 3},
            FunctionOwnership.propagate(fixed, graph, () -> {}));
    }

    @Test
    void singleOwnerCycleAndUnreachableComponentRemainDistinct() {
        int[] fixed = {4, 0, 0, 0, 0};
        int[][] graph = {{1}, {2}, {1}, {4}, {3}};
        assertArrayEquals(new int[] {4, 4, 4, 0, 0},
            FunctionOwnership.propagate(fixed, graph, () -> {}));
    }

    @Test
    void detectsInvalidGraphDimensions() {
        assertThrows(IllegalArgumentException.class,
            () -> FunctionOwnership.propagate(new int[1], new int[0][], () -> {}));
    }
}
