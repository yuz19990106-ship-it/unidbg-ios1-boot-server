package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.worker.Worker;
import com.github.unidbg.worker.WorkerLoan;
import com.github.unidbg.worker.WorkerPool;
import com.github.unidbg.worker.WorkerPoolFactory;
import lombok.SneakyThrows;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

@Service("gorgonWorker")
public class GorgonServiceWorker implements Worker, DisposableBean {
    private static final Logger log = LoggerFactory.getLogger(GorgonServiceWorker.class);

    private UnidbgProperties unidbgProperties;
    private WorkerPool pool;
    private GorgonService gorgonService;

    protected GorgonServiceWorker() {
        // 仅供 Spring CGLIB 代理子类使用
    }

    public GorgonServiceWorker(UnidbgProperties unidbgProperties) {
        this(unidbgProperties, 4, null);
    }

    public GorgonServiceWorker(UnidbgProperties unidbgProperties, int poolSize) {
        this(unidbgProperties, poolSize, null);
    }

    @Autowired
    public GorgonServiceWorker(
        UnidbgProperties unidbgProperties,
        @Value("${spring.task.execution.pool.core-size:4}") int poolSize,
        GraceIpaEngine sharedEngine
    ) {
        this.unidbgProperties = unidbgProperties;
        if (this.unidbgProperties.isAsync()) {
            int effectivePoolSize = Math.max(poolSize, 1);
            this.pool = WorkerPoolFactory.create(
                () -> new GorgonServiceWorker(unidbgProperties.copy(), this.pool, sharedEngine),
                effectivePoolSize
            );
            log.info("[UNIDBG-TRACE][GorgonWorker][INIT] mode=ASYNC_POOL poolSize={}", effectivePoolSize);
        } else {
            this.gorgonService = sharedEngine != null
                ? new GorgonService(unidbgProperties, sharedEngine, false)
                : new GorgonService(unidbgProperties);
            log.info("[UNIDBG-TRACE][GorgonWorker][INIT] mode=SHARED_SINGLETON sharedEngine={}", sharedEngine != null);
        }
    }

    private GorgonServiceWorker(UnidbgProperties props, WorkerPool pool, GraceIpaEngine sharedEngine) {
        this.pool = pool;
        this.unidbgProperties = props;
        log.info("[UNIDBG-TRACE][GorgonWorker][POOL-WORKER] dynarmic={}, verbose={}, ipa={}",
            props.isDynarmic(), props.isVerbose(), props.getIpaPath());
        // 池内 worker 共用 Spring 注入的单线程 GraceIpaEngine（引擎本身串行执行，
        // 每个 worker 各加载一份 ~575MB IPA 并不能提升并发，只会成倍占用内存）。
        this.gorgonService = sharedEngine != null
            ? new GorgonService(props, sharedEngine, false)
            : new GorgonService(props);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<Map<String, String>> getGorgon(String url, byte[] body) {
        return computeGorgon(url, body, null);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<Map<String, String>> getGorgon(String url, byte[] body, String cookie) {
        return computeGorgon(url, body, cookie);
    }

    private CompletableFuture<Map<String, String>> computeGorgon(String url, byte[] body, String cookie)
            throws InterruptedException {
        Map<String, String> headers;
        long start = System.currentTimeMillis();

        if (this.unidbgProperties.isAsync()) {
            while (!Thread.currentThread().isInterrupted()) {
                try (WorkerLoan<GorgonServiceWorker> loan = pool.borrow(2, TimeUnit.SECONDS)) {
                    if (loan == null) {
                        continue;
                    }
                    headers = loan.get().doWork(url, body, cookie);
                    long elapsed = System.currentTimeMillis() - start;
                    log.debug("[UNIDBG-TRACE][GorgonWorker][DONE] async=true elapsedMs={} cookieFlag={}",
                        elapsed, cookie != null ? "c0" : "80");
                    return CompletableFuture.completedFuture(headers);
                }
            }
            throw new InterruptedException("Interrupted while borrowing GorgonServiceWorker");
        } else {
            synchronized (this) {
                headers = this.doWork(url, body, cookie);
            }
            long elapsed = System.currentTimeMillis() - start;
            log.debug("[UNIDBG-TRACE][GorgonWorker][DONE] async=false elapsedMs={} cookieFlag={}",
                elapsed, cookie != null ? "c0" : "80");
            return CompletableFuture.completedFuture(headers);
        }
    }

    private Map<String, String> doWork(String url, byte[] body, String cookie) {
        return gorgonService.getGorgon(url, body, cookie);
    }

    @Override
    public void destroy() {
        if (pool != null && gorgonService == null) {
            try {
                pool.close();
            } catch (IOException e) {
                log.error("关闭 Gorgon WorkerPool 失败", e);
            }
        }
        if (gorgonService != null) {
            try {
                gorgonService.destroy();
            } catch (Exception e) {
                log.error("销毁 GorgonService 失败", e);
            } finally {
                gorgonService = null;
            }
        }
    }
}
