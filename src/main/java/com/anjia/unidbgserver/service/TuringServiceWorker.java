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
        this(unidbgProperties, 4);
    }

    @Autowired
    public TuringServiceWorker(
        UnidbgProperties unidbgProperties,
        @Value("${spring.task.execution.pool.core-size:4}") int poolSize
    ) {
        this.unidbgProperties = unidbgProperties;
        if (this.unidbgProperties.isAsync()) {
            int effectivePoolSize = Math.max(poolSize, 1);
            this.pool = WorkerPoolFactory.create(
                () -> new TuringServiceWorker(unidbgProperties.copy(), this.pool),
                effectivePoolSize
            );
            log.info("Turing 线程池大小: {}", effectivePoolSize);
        } else {
            this.turingService = new TuringService(unidbgProperties);
        }
    }

    private TuringServiceWorker(UnidbgProperties props, WorkerPool pool) {
        this.pool = pool;
        this.unidbgProperties = props;
        log.info("Turing worker 启动: dynarmic={}, verbose={}, ipa={}",
            props.isDynarmic(), props.isVerbose(), props.getIpaPath());
        this.turingService = new TuringService(props);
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

        log.info("Turing argus: {}ms", System.currentTimeMillis() - start);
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
