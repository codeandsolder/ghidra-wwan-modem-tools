package mtk_mddb.ghidra;

import static org.junit.jupiter.api.Assertions.*;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

class LatestOperationTest {
    private static void await(CountDownLatch latch) throws InterruptedException {
        assertTrue(latch.await(10, TimeUnit.SECONDS), "worker did not finish");
    }

    @Test
    void replacementInterruptsAndDiscardsLateOpenResult() throws Exception {
        var scope = new LatestOperation();
        var entered = new CountDownLatch(1);
        var discarded = new CountDownLatch(1);
        var latest = new CountDownLatch(1);
        var stale = new AtomicInteger();
        var interrupt = new AtomicInteger();
        SwingUtilities.invokeAndWait(() -> scope.start(() -> {
            entered.countDown();
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                interrupt.incrementAndGet();
            }
            return "old database";
        }, value -> stale.incrementAndGet(), e -> stale.incrementAndGet(), value -> discarded.countDown()));
        await(entered);
        SwingUtilities.invokeAndWait(() -> scope.start(() -> "new database",
            value -> latest.countDown(), e -> stale.incrementAndGet(), value -> stale.incrementAndGet()));
        await(latest);
        await(discarded);
        assertEquals(1, interrupt.get());
        assertEquals(0, stale.get());
    }

    @Test
    void closedScopeSuppressesLateFailureAndNewWork() throws Exception {
        var scope = new LatestOperation();
        var entered = new CountDownLatch(1);
        var exited = new CountDownLatch(1);
        var callbacks = new AtomicInteger();
        SwingUtilities.invokeAndWait(() -> scope.start(() -> {
            entered.countDown();
            try {
                new CountDownLatch(1).await();
            } finally {
                exited.countDown();
            }
            return "unexpected";
        }, value -> callbacks.incrementAndGet(), e -> callbacks.incrementAndGet(), value -> callbacks.incrementAndGet()));
        await(entered);
        SwingUtilities.invokeAndWait(() -> {
            scope.close();
            scope.start(() -> {
                callbacks.incrementAndGet();
                return "unexpected";
            }, value -> callbacks.incrementAndGet(), e -> callbacks.incrementAndGet(), value -> callbacks.incrementAndGet());
        });
        await(exited);
        SwingUtilities.invokeAndWait(() -> {});
        assertEquals(0, callbacks.get());
    }
}
