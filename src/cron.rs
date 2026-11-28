use std::sync::Arc;
use tokio_cron_scheduler::{Job, JobScheduler};

use crate::app::App;

pub async fn start(app: Arc<App>) -> anyhow::Result<JobScheduler> {
    let sched = JobScheduler::new().await?;
    let cfg = app.config.cache.cron.clone();

    let a = app.clone();
    sched
        .add(Job::new_async(
            cfg.refresh_schedule.clone(),
            move |_, _| {
                let a = a.clone();
                Box::pin(async move {
                    let started = std::time::Instant::now();
                    metrics::counter!("doh_to_dns_cron_runs_total", "job"=>"refresh_job")
                        .increment(1);
                    if let Err(e) = a.refresh_hot_once().await {
                        tracing::warn!(event="cron_error",job="refresh_job",error=%e);
                        metrics::counter!("doh_to_dns_cron_errors_total", "job"=>"refresh_job")
                            .increment(1);
                    }
                    metrics::histogram!("doh_to_dns_cron_duration_seconds", "job"=>"refresh_job")
                        .record(started.elapsed().as_secs_f64());
                })
            },
        )?)
        .await?;

    let a = app.clone();
    sched
        .add(Job::new_async(
            cfg.cleanup_schedule.clone(),
            move |_, _| {
                let a = a.clone();
                Box::pin(async move {
                    let started = std::time::Instant::now();
                    metrics::counter!("doh_to_dns_cron_runs_total", "job"=>"cleanup_job")
                        .increment(1);
                    if let Err(e) = a.cleanup_once().await {
                        tracing::warn!(event="cron_error",job="cleanup_job",error=%e);
                        metrics::counter!("doh_to_dns_cron_errors_total", "job"=>"cleanup_job")
                            .increment(1);
                    }
                    metrics::histogram!("doh_to_dns_cron_duration_seconds", "job"=>"cleanup_job")
                        .record(started.elapsed().as_secs_f64());
                })
            },
        )?)
        .await?;

    let a = app.clone();
    sched
        .add(Job::new_async(
            cfg.log_purge_schedule.clone(),
            move |_, _| {
                let a = a.clone();
                Box::pin(async move {
                    let started = std::time::Instant::now();
                    metrics::counter!("doh_to_dns_cron_runs_total", "job"=>"log_purge")
                        .increment(1);
                    if let Err(e) = a.purge_logs_once().await {
                        tracing::warn!(event="cron_error",job="log_purge",error=%e);
                        metrics::counter!("doh_to_dns_cron_errors_total", "job"=>"log_purge")
                            .increment(1);
                    }
                    metrics::histogram!("doh_to_dns_cron_duration_seconds", "job"=>"log_purge")
                        .record(started.elapsed().as_secs_f64());
                })
            },
        )?)
        .await?;

    // Upstream health metrics are updated by real requests; this job records scheduler liveness.
    sched
        .add(Job::new_async(cfg.health_schedule.clone(), move |_, _| {
            Box::pin(async {
                metrics::counter!("doh_to_dns_cron_runs_total", "job"=>"upstream_health")
                    .increment(1);
            })
        })?)
        .await?;

    sched.start().await?;
    Ok(sched)
}
