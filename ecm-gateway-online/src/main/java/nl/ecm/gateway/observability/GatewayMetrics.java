package nl.ecm.gateway.observability;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.metrics.DoubleHistogram;
import io.opentelemetry.api.metrics.LongCounter;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.api.metrics.ObservableLongCounter;
import io.opentelemetry.api.metrics.ObservableLongGauge;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;

/**
 * Custom OpenTelemetry business metrics exported over OTLP to Grafana / OpenShift User Workload Monitoring.
 */
@ApplicationScoped
public class GatewayMetrics {

    private static final AttributeKey<String> ATTR_PROTOCOL = AttributeKey.stringKey("protocol");
    private static final AttributeKey<String> ATTR_METHOD = AttributeKey.stringKey("method");
    private static final AttributeKey<String> ATTR_STATUS_CLASS = AttributeKey.stringKey("status_class");

    @Inject
    Meter meter;

    @Inject
    VirtualThreadExecutor virtualThreads;

    private LongCounter requestCounter;
    private DoubleHistogram requestDurationMs;
    private LongCounter contentDownloadBytes;
    private ObservableLongGauge bulkheadActiveGauge;
    private ObservableLongCounter bulkheadRejectedCounter;

    @PostConstruct
    void init() {
        requestCounter = meter.counterBuilder("ecm.gateway.requests")
                .setDescription("Total WebDAV, WOPI, and REST/JSON gateway requests")
                .setUnit("1")
                .build();

        requestDurationMs = meter.histogramBuilder("ecm.gateway.request.duration")
                .setDescription("Gateway request latency in milliseconds")
                .setUnit("ms")
                .build();

        contentDownloadBytes = meter.counterBuilder("ecm.gateway.content.download.bytes")
                .setDescription("Total document content bytes streamed to clients")
                .setUnit("By")
                .build();

        bulkheadActiveGauge = meter.gaugeBuilder("ecm.gateway.bulkhead.active")
                .setDescription("Current active backend virtual-thread operations")
                .ofLongs()
                .buildWithCallback(m -> m.record(virtualThreads.activeCount()));

        bulkheadRejectedCounter = meter.counterBuilder("ecm.gateway.bulkhead.rejected")
                .setDescription("Total backend requests rejected due to bulkhead saturation")
                .buildWithCallback(m -> m.record(virtualThreads.rejectedCount()));
    }

    public void recordRequest(String protocol, String method, int statusCode, long durationMs) {
        if (requestCounter == null) {
            return;
        }
        String statusClass = (statusCode / 100) + "xx";
        Attributes attrs = Attributes.of(
                ATTR_PROTOCOL, protocol == null ? "UNKNOWN" : protocol,
                ATTR_METHOD, method == null ? "UNKNOWN" : method,
                ATTR_STATUS_CLASS, statusClass
        );
        requestCounter.add(1L, attrs);
        requestDurationMs.record(Math.max(0L, durationMs), attrs);
    }

    public void recordDownloadBytes(String protocol, long bytes) {
        if (contentDownloadBytes == null || bytes <= 0) {
            return;
        }
        contentDownloadBytes.add(bytes, Attributes.of(
                ATTR_PROTOCOL, protocol == null ? "UNKNOWN" : protocol
        ));
    }

    @PreDestroy
    void close() {
        if (bulkheadActiveGauge != null) {
            bulkheadActiveGauge.close();
        }
        if (bulkheadRejectedCounter != null) {
            bulkheadRejectedCounter.close();
        }
    }
}
