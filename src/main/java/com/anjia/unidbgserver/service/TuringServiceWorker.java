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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

@Service("turingWorker")
public class TuringServiceWorker implements Worker, DisposableBean {
    private static final Logger log = LoggerFactory.getLogger(TuringServiceWorker.class);

    private UnidbgProperties unidbgProperties;
    private WorkerPool pool;
    private TuringService turingService;

    protected TuringServiceWorker() {
        // 仅供 Spring CGLIB 代理子类使用
    }

    public TuringServiceWorker(UnidbgProperties unidbgProperties) {
        this(unidbgProperties, 4, null);
    }

    public TuringServiceWorker(UnidbgProperties unidbgProperties, int poolSize) {
        this(unidbgProperties, poolSize, null);
    }

    @Autowired
    public TuringServiceWorker(
        UnidbgProperties unidbgProperties,
        @Value("${spring.task.execution.pool.core-size:4}") int poolSize,
        GraceIpaEngine sharedEngine
    ) {
        this.unidbgProperties = unidbgProperties;
        if (this.unidbgProperties.isAsync()) {
            int effectivePoolSize = Math.max(poolSize, 1);
            this.pool = WorkerPoolFactory.create(
                () -> new TuringServiceWorker(unidbgProperties.copy(), this.pool, sharedEngine),
                effectivePoolSize
            );
            log.info("[UNIDBG-TRACE][TuringWorker][INIT] mode=ASYNC_POOL poolSize={}", effectivePoolSize);
        } else {
            this.turingService = sharedEngine != null
                ? new TuringService(unidbgProperties, sharedEngine, false)
                : new TuringService(unidbgProperties);
            log.info("[UNIDBG-TRACE][TuringWorker][INIT] mode=SHARED_SINGLETON sharedEngine={}", sharedEngine != null);
        }
    }

    private TuringServiceWorker(UnidbgProperties props, WorkerPool pool, GraceIpaEngine sharedEngine) {
        this.pool = pool;
        this.unidbgProperties = props;
        log.info("[UNIDBG-TRACE][TuringWorker][POOL-WORKER] dynarmic={}, verbose={}, ipa={}",
            props.isDynarmic(), props.isVerbose(), props.getIpaPath());
        // 池内 worker 共用 Spring 注入的单线程 GraceIpaEngine（引擎本身串行执行，
        // 每个 worker 各加载一份 ~575MB IPA 并不能提升并发，只会成倍占用内存）。
        this.turingService = sharedEngine != null
            ? new TuringService(props, sharedEngine, false)
            : new TuringService(props);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<String> getArgus(String url, byte[] body) {
        String result = null;
        long start = System.currentTimeMillis();

        if (this.unidbgProperties.isAsync()) {
            while (!Thread.currentThread().isInterrupted()) {
                try (WorkerLoan<TuringServiceWorker> loan = pool.borrow(2, TimeUnit.SECONDS)) {
                    if (loan == null) {
                        continue;
                    }
                    result = loan.get().doWork(url, body);
                    break;
                }
            }
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("Interrupted while borrowing TuringServiceWorker");
            }
        } else {
            synchronized (this) {
                result = this.doWork(url, body);
            }
        }

        log.debug("[UNIDBG-TRACE][TuringWorker][DONE] elapsedMs={} argusLen={}",
            System.currentTimeMillis() - start, result != null ? result.length() : -1);
        return CompletableFuture.completedFuture(result);
    }

    private String doWork(String url, byte[] body) {
        return turingService.getArgus(url, body);
    }

    @Override
    public void destroy() {
        if (pool != null && turingService == null) {
            try {
                pool.close();
            } catch (IOException e) {
                log.error("关闭 Turing WorkerPool 失败", e);
            }
        }
        if (turingService != null) {
            try {
                turingService.destroy();
            } catch (Exception e) {
                log.error("销毁 TuringService 失败", e);
            } finally {
                turingService = null;
            }
        }
    }
}
