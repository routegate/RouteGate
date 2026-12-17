package updates

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/routegate/routegate/backend/internal/audit"
)

const (
	ErrorCodePreflightInterrupted = "preflight_interrupted"
	ErrorCodeDiscoveryInterrupted = "discovery_interrupted"
	ErrorCodeStageInterrupted     = "stage_interrupted"
	ErrorCodeApplyOutcomeUnknown  = "apply_outcome_unknown"
)

type interruptedJobRepository interface {
	ListInterruptedJobs(context.Context) ([]Job, error)
	Fail(context.Context, string, string) (Job, error)
}

type interruptedStageCleaner interface {
	Cleanup(string) error
}

func RecoverInterruptedJobs(ctx context.Context, logger *slog.Logger, pool *pgxpool.Pool) error {
	return recoverInterruptedJobsWithCleaner(ctx, logger, NewRepository(pool), audit.NewRecorder(logger, pool), newReleaseArtifactStager())
}

func recoverInterruptedJobs(ctx context.Context, logger *slog.Logger, repo interruptedJobRepository, recorder auditRecorder) error {
	return recoverInterruptedJobsWithCleaner(ctx, logger, repo, recorder, nil)
}

func recoverInterruptedJobsWithCleaner(ctx context.Context, logger *slog.Logger, repo interruptedJobRepository, recorder auditRecorder, cleaner interruptedStageCleaner) error {
	jobs, err := repo.ListInterruptedJobs(ctx)
	if err != nil {
		return err
	}

	for _, interrupted := range jobs {
		errorCode := interruptedErrorCode(interrupted.Operation)
		if errorCode == "" {
			continue
		}

		if interrupted.Operation == OperationStage {
			if cleaner == nil {
				return errors.New("interrupted stage recovery requires staging cleanup")
			}
			if err := cleaner.Cleanup(interrupted.ID); err != nil {
				return fmt.Errorf("clean interrupted update stage %s: %w", interrupted.ID, err)
			}
		}

		job, err := repo.Fail(ctx, interrupted.ID, errorCode)
		if err != nil {
			return fmt.Errorf("terminalize interrupted update job %s: %w", interrupted.ID, err)
		}

		action := interruptedAuditAction(job.Operation)
		if action == "" {
			continue
		}
		if recorder != nil {
			recorder.RecordSafe(ctx, audit.EventInput{
				ActorType:    audit.ActorTypeSystem,
				Action:       action,
				ResourceType: "update_job",
				ResourceID:   job.ID,
				Result:       audit.ResultFailure,
				Metadata: map[string]any{
					"operation":  job.Operation,
					"stage":      job.Stage,
					"status":     job.Status,
					"error_code": job.ErrorCode,
				},
			})
		}
	}

	if len(jobs) > 0 && logger != nil {
		logger.Warn("recovered interrupted update jobs", "count", len(jobs))
	}
	return nil
}

func interruptedErrorCode(operation string) string {
	switch operation {
	case OperationPreflight:
		return ErrorCodePreflightInterrupted
	case OperationDiscovery:
		return ErrorCodeDiscoveryInterrupted
	case OperationStage:
		return ErrorCodeStageInterrupted
	case OperationApply:
		return ErrorCodeApplyOutcomeUnknown
	default:
		return ""
	}
}

func interruptedAuditAction(operation string) string {
	switch operation {
	case OperationPreflight:
		return "update.preflight.interrupted"
	case OperationDiscovery:
		return "update.discovery.interrupted"
	case OperationStage:
		return "update.stage.interrupted"
	case OperationApply:
		return "update.apply.outcome_unknown"
	default:
		return ""
	}
}

func (r *Repository) ListInterruptedJobs(ctx context.Context) ([]Job, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT
			id::text,
			operation,
			status,
			stage,
			request_payload,
			result_payload,
			COALESCE(error_code, ''),
			COALESCE(created_by_user_id::text, ''),
			created_at,
			updated_at,
			started_at,
			completed_at
		FROM update_jobs
		WHERE operation IN ($1, $2, $3, $4)
		  AND status IN ($5, $6)
		ORDER BY created_at ASC
	`, OperationPreflight, OperationDiscovery, OperationStage, OperationApply, StatusPending, StatusRunning)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	jobs := make([]Job, 0)
	for rows.Next() {
		job, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return jobs, nil
}
