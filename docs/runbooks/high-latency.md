# Runbook: High Latency

**Alert:** p99 latency > 500ms for 5 minutes
**Severity:** P2 (performance degradation)

## Steps

1. **Check latency heatmap**
   `grafana.lumina.io` → Latency panel
   Identify which endpoint is slow.

2. **Check database query performance**
   ```sql
   SELECT query, mean_time, calls
   FROM pg_stat_statements
   ORDER BY mean_time DESC
   LIMIT 10;
   ```

3. **Check Redis**
   ```bash
   redis-cli info stats
   redis-cli slowlog get 10
   ```

4. **Check federation**
   ```bash
   curl -s https://api.lumina.io/metrics | grep federation
   ```

5. **Scale up**
   ```bash
   kubectl scale deployment lumina-server --replicas=5
   ```

6. **If sustained: enable autoscaling**
   ```bash
   kubectl apply -f infra/helm/lumina/templates/hpa.yaml
   ```

7. **Post-mortem**
