package io.github.eduu115.authzsnapshot.spike.automock;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A local server that accepts and counts connections. The datasource, Kafka and Redis addresses of a test are pointed at
 * it: if anything in the context tries to reach infrastructure, the counter goes up.
 */
final class ConnectionSentinel implements AutoCloseable {

    /** Shared by the slice tests, which must never connect. */
    private static final ConnectionSentinel SHARED = new ConnectionSentinel();

    private final AtomicInteger accepted = new AtomicInteger();
    private final ServerSocket server;

    ConnectionSentinel() {
        try {
            server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        Thread acceptor = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket ignored = server.accept()) {
                    accepted.incrementAndGet();
                } catch (IOException e) {
                    return;
                }
            }
        }, "connection-sentinel");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    static ConnectionSentinel shared() {
        return SHARED;
    }

    int port() {
        return server.getLocalPort();
    }

    int accepted() {
        return accepted.get();
    }

    @Override
    public void close() throws IOException {
        server.close();
    }
}
