package com.anjia.unidbgserver.service;

import com.anjia.unidbgserver.config.UnidbgProperties;
import com.github.unidbg.utils.Inspector;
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
import java.util.function.Function;

@Service("ttEncryptWorker")
public class TTEncryptServiceWorker implements Worker, DisposableBean {
    private static final Logger log = LoggerFactory.getLogger(TTEncryptServiceWorker.class);

    private UnidbgProperties unidbgProperties;
    private WorkerPool pool;
    private TTEncryptService ttEncryptService;

    protected TTEncryptServiceWorker() {
        // 仅供 Spring CGLIB 代理子类使用，严禁在此初始化空连接池
    }

    public TTEncryptServiceWorker(UnidbgProperties unidbgProperties) {
        this(unidbgProperties, 4, null);
    }

    public TTEncryptServiceWorker(UnidbgProperties unidbgProperties, int poolSize) {
        this(unidbgProperties, poolSize, null);
    }

    @Autowired
    public TTEncryptServiceWorker(
        UnidbgProperties unidbgProperties,
        @Value("${spring.task.execution.pool.core-size:4}") int poolSize,
        GraceIpaEngine sharedEngine
    ) {
        this.unidbgProperties = unidbgProperties;
        if (this.unidbgProperties.isAsync()) {
            int effectivePoolSize = Math.max(poolSize, 1);
            this.pool = WorkerPoolFactory.create(
                () -> new TTEncryptServiceWorker(unidbgProperties.copy(), this.pool, sharedEngine),
                effectivePoolSize
            );
            log.info("[UNIDBG-TRACE][TTEncryptWorker][INIT] mode=ASYNC_POOL poolSize={}", effectivePoolSize);
        } else {
            this.ttEncryptService = sharedEngine != null
                ? new TTEncryptService(unidbgProperties, sharedEngine, false)
                : new TTEncryptService(unidbgProperties);
            log.info("[UNIDBG-TRACE][TTEncryptWorker][INIT] mode=SHARED_SINGLETON sharedEngine={}", sharedEngine != null);
        }
    }

    private TTEncryptServiceWorker(UnidbgProperties props, WorkerPool pool, GraceIpaEngine sharedEngine) {
        this.pool = pool;
        this.unidbgProperties = props;
        log.info("[UNIDBG-TRACE][TTEncryptWorker][POOL-WORKER] dynarmic={}, verbose={}, ipa={}",
            props.isDynarmic(), props.isVerbose(), props.getIpaPath());
        // 池内 worker 共用 Spring 注入的单线程 GraceIpaEngine（引擎本身串行执行，
        // 每个 worker 各加载一份 ~575MB IPA 并不能提升并发，只会成倍占用内存）。
        this.ttEncryptService = sharedEngine != null
            ? new TTEncryptService(props, sharedEngine, false)
            : new TTEncryptService(props);
    }

    private <T> T executeWithWorker(Function<TTEncryptService, T> action) throws InterruptedException {
        if (this.unidbgProperties.isAsync()) {
            while (!Thread.currentThread().isInterrupted()) {
                try (WorkerLoan<TTEncryptServiceWorker> loan = pool.borrow(2, TimeUnit.SECONDS)) {
                    if (loan == null) {
                        continue;
                    }
                    return action.apply(loan.get().ttEncryptService);
                }
            }
            throw new InterruptedException("Interrupted while borrowing TTEncryptServiceWorker");
        }
        synchronized (this) {
            return action.apply(this.ttEncryptService);
        }
    }

    @Async
    @SneakyThrows
    public CompletableFuture<byte[]> ttEncrypt(String key1, String body) {
        long start = System.currentTimeMillis();
        byte[] data = executeWithWorker(service -> service.ttEncrypt(body));
        if (this.unidbgProperties.isVerbose()) {
            Inspector.inspect(data, Thread.currentThread().getName() + ": " + (System.currentTimeMillis() - start) + "ms");
        }
        return CompletableFuture.completedFuture(data);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<byte[]> ttDecrypt(byte[] encrypted) {
        byte[] result = executeWithWorker(service -> service.ttDecrypt(encrypted));
        return CompletableFuture.completedFuture(result);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<byte[]> tcEncrypt(byte[] plaintext) {
        byte[] result = executeWithWorker(service -> service.tcEncrypt(plaintext));
        return CompletableFuture.completedFuture(result);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<byte[]> tcEncrypt(byte[] plaintext, byte[] seed) {
        byte[] result = executeWithWorker(service -> service.tcEncrypt(plaintext, seed));
        return CompletableFuture.completedFuture(result);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<byte[]> tcDecrypt(byte[] encrypted) {
        byte[] result = executeWithWorker(service -> service.tcDecrypt(encrypted));
        return CompletableFuture.completedFuture(result);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<byte[]> decompressBVX2(byte[] bvx2Data) {
        byte[] result = executeWithWorker(service -> service.decompressBVX2(bvx2Data));
        return CompletableFuture.completedFuture(result);
    }

    @Async
    @SneakyThrows
    public CompletableFuture<byte[]> compressBVX2(byte[] rawData) {
        byte[] result = executeWithWorker(service -> service.compressBVX2(rawData));
        return CompletableFuture.completedFuture(result);
    }

    @Override
    public void destroy() {
        if (pool != null && ttEncryptService == null) {
            try {
                pool.close();
            } catch (IOException e) {
                log.error("关闭 TTEncrypt WorkerPool 失败", e);
            }
        }
        if (ttEncryptService != null) {
            try {
                ttEncryptService.destroy();
            } catch (Exception e) {
                log.error("销毁 TTEncryptService 失败", e);
            } finally {
                ttEncryptService = null;
            }
        }
    }
}
