package mtk_mddb.core;

import java.util.concurrent.CancellationException;

/** Cooperative cancellation for the synchronous database API. */
public final class OperationCancellation {
    private OperationCancellation() {}

    public static void check() {
        if (Thread.currentThread().isInterrupted()) {
            throw new CancellationException("MDDB operation interrupted");
        }
    }
}
