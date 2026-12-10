package mtk_mddb.ghidra;

import static org.junit.jupiter.api.Assertions.*;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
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
            return lateOpen(interrupt);
        }, value -> stale.incrementAndGet(), e -> stale.incrementAndGet(), value -> discarded.countDown()));
        await(entered);
        SwingUtilities.invokeAndWait(() -> scope.start(() -> "new database",
            value -> latest.countDown(), e -> stale.incrementAndGet(), value -> stale.incrementAndGet()));
        await(latest);
        await(discarded);
        assertEquals(1, interrupt.get());
        assertEquals(0, stale.get());
    }

    private static String lateOpen(AtomicInteger interrupt) {
        try {
            new CountDownLatch(1).await();
        } catch (InterruptedException e) {
            interrupt.incrementAndGet();
        }
        return "old database";
    }

    @Test
    void closedScopeSuppressesLateFailureAndNewWork() throws Exception {
        var completions = new LinkedBlockingQueue<Runnable>();
        var scope = new LatestOperation(completions::add);
        var entered = new CountDownLatch(1);
        var callbacks = new AtomicInteger();
        SwingUtilities.invokeAndWait(() -> scope.start(() -> {
            entered.countDown();
            new CountDownLatch(1).await();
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
        Runnable completion = completions.poll(10, TimeUnit.SECONDS);
        assertNotNull(completion);
        SwingUtilities.invokeAndWait(completion);
        assertEquals(0, callbacks.get());
    }

    @Test
    void currentFailureIsDeliveredAndCancelDiscardsAlreadyCompletedValue() throws Exception {
        var completions = new LinkedBlockingQueue<Runnable>();
        var scope = new LatestOperation(completions::add);
        var failures = new AtomicInteger();
        var discarded = new AtomicInteger();
        var success = new AtomicInteger();
        SwingUtilities.invokeAndWait(() -> scope.start(LatestOperationTest::failOpen, value -> success.incrementAndGet(), e -> failures.incrementAndGet(), value -> discarded.incrementAndGet()));
        Runnable failed = completions.poll(10, TimeUnit.SECONDS);
        assertNotNull(failed);
        SwingUtilities.invokeAndWait(failed);
        assertEquals(1, failures.get());

        SwingUtilities.invokeAndWait(() -> scope.start(() -> "opened database",
            value -> success.incrementAndGet(), e -> failures.incrementAndGet(), value -> discarded.incrementAndGet()));
        Runnable late = completions.poll(10, TimeUnit.SECONDS);
        assertNotNull(late);
        SwingUtilities.invokeAndWait(() -> {
            scope.cancel();
            late.run();
        });
        assertEquals(1, discarded.get());
        assertEquals(0, success.get());
        assertEquals(1, failures.get());
    }

    private static String failOpen() throws java.io.IOException {
        throw new java.io.IOException("bad database");
    }
}
