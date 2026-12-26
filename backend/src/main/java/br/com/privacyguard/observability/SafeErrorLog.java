package br.com.privacyguard.observability;

/**
 * What the application writes to the log about a failure: the exception types and where they were thrown, never the
 * exception message. A message can quote the input that caused it (a request body, an address, a token), and the log
 * must not become a second copy of that data. The trace id of the request is added by the log pattern.
 */
public final class SafeErrorLog {
    private static final int MAX_CAUSES = 5;
    private static final int MAX_FRAMES = 12;

    private SafeErrorLog() {}

    public static String describe(Throwable error) {
        if (error == null) return "unknown";
        StringBuilder text = new StringBuilder();
        Throwable current = error;
        Throwable root = error;
        for (int depth = 0; current != null && depth < MAX_CAUSES; depth++) {
            if (depth > 0) text.append(" <- ");
            text.append(current.getClass().getName());
            root = current;
            current = current.getCause() == current ? null : current.getCause();
        }
        StackTraceElement[] frames = root.getStackTrace();
        int limit = Math.min(frames.length, MAX_FRAMES);
        if (limit > 0) text.append(" at ");
        for (int index = 0; index < limit; index++) {
            if (index > 0) text.append(" < ");
            StackTraceElement frame = frames[index];
            text.append(frame.getClassName()).append('.').append(frame.getMethodName()).append(':').append(frame.getLineNumber());
        }
        return text.toString();
    }
}
