package mtk_mddb.ghidra;

import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.FutureTask;
import java.util.function.Consumer;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;

/** EDT-confined ownership of the latest interactive operation. A cancelled worker
 * can still return a resource; completion is posted by the worker itself rather
 * than SwingWorker.done(), which may run before cancelled work actually exits. */
final class LatestOperation {
    private SwingWorker<Void, Void> current;
    private boolean closed;
    private final Executor completionExecutor;

    LatestOperation() {
        this(SwingUtilities::invokeLater);
    }

    /** Completion executor must dispatch onto the EDT. */
    LatestOperation(Executor completionExecutor) {
        this.completionExecutor = completionExecutor;
    }

    boolean isClosed() {
        return closed;
    }

    void cancel() {
        var old = current;
        current = null;
        if (old != null) {
            old.cancel(true);
        }
    }

    void close() {
        closed = true;
        cancel();
    }

    <T> void start(Callable<T> work, Consumer<T> success, Consumer<Throwable> failure,
            Consumer<T> discard) {
        if (closed) {
            return;
        }
        cancel();
        var worker = new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() {
                // Do not cancel this inner future: cancellation must not erase a
                // successfully opened resource that still needs to be disposed.
                var result = new FutureTask<>(work);
                result.run();
                completionExecutor.execute(() -> {
                    boolean active = equals(current) && !closed;
                    if (active) {
                        current = null;
                    }
                    try {
                        T value = result.get();
                        if (active) {
                            success.accept(value);
                        } else {
                            discard.accept(value);
                        }
                    } catch (ExecutionException e) {
                        if (active) {
                            failure.accept(e.getCause());
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        if (active) {
                            failure.accept(e);
                        }
                    }
                });
                return null;
            }
        };
        current = worker;
        worker.execute();
    }
}
