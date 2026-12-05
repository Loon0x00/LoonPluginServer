package main

import (
	"context"
	"time"
)

// statisticsPeriod 描述后台选中的统计周期及 SQLite 的日期分组方式。
type statisticsPeriod struct {
	name         string
	currentLabel string
	first        string
	second       string
}

// statisticsRow 保存单个 UTC 周期内的下载和新增注册用户数。
type statisticsRow struct {
	Label     string
	Downloads int64
	NewUsers  int64
}

// statisticsReport 包含当前周期、历史周期和累计注册用户数。
type statisticsReport struct {
	Current    statisticsRow
	Rows       []statisticsRow
	TotalUsers int64
}

// selectStatisticsPeriod 根据后台选项选择日历周期，周统计以周一为起点。
func selectStatisticsPeriod(name string) statisticsPeriod {
	switch name {
	case "week":
		return statisticsPeriod{"week", "本周", "-6 days", "weekday 1"}
	case "month":
		return statisticsPeriod{"month", "本月", "start of month", "+0 days"}
	case "year":
		return statisticsPeriod{"year", "今年", "start of year", "+0 days"}
	default:
		return statisticsPeriod{"day", "今日", "+0 days", "+0 days"}
	}
}

// recordDownload 将一次已完整写出的插件包累计到发送完成时对应的 UTC 日期。
// ctx 控制 SQLite 写入的最长时间，sentAt 是响应写出完成的时间。
func (s *authStore) recordDownload(ctx context.Context, sentAt time.Time) error {
	day := sentAt.UTC().Truncate(24 * time.Hour).Unix()
	_, err := s.db.ExecContext(ctx, `INSERT INTO daily_downloads (day_start, download_count) VALUES (?, 1)
		ON CONFLICT(day_start) DO UPDATE SET download_count = download_count + 1`, day)
	return err
}

// statistics 汇总下载与注册历史，用空记录确保当前周期在没有活动时仍可显示。
// ctx 跟随后台请求，period 决定分组粒度，now 用于确定当前 UTC 周期。
func (s *authStore) statistics(ctx context.Context, period statisticsPeriod, now time.Time) (statisticsReport, error) {
	rows, err := s.db.QueryContext(ctx, `WITH activity(timestamp, downloads, new_users, current_period) AS (
		SELECT day_start, download_count, 0, 0 FROM daily_downloads
		UNION ALL SELECT registered_at, 0, 1, 0 FROM app_attest_keys
		UNION ALL SELECT ?, 0, 0, 1
	)
	SELECT date(timestamp, 'unixepoch', ?, ?) AS period_start,
		SUM(downloads), SUM(new_users), MAX(current_period)
	FROM activity
	GROUP BY period_start ORDER BY period_start DESC`, now.Unix(), period.first, period.second)
	if err != nil {
		return statisticsReport{}, err
	}
	defer rows.Close()

	var report statisticsReport
	for rows.Next() {
		var row statisticsRow
		var start string
		var current bool
		if err := rows.Scan(&start, &row.Downloads, &row.NewUsers, &current); err != nil {
			return statisticsReport{}, err
		}
		row.Label = period.label(start)
		if current {
			report.Current = row
		}
		report.TotalUsers += row.NewUsers
		report.Rows = append(report.Rows, row)
	}
	return report, rows.Err()
}

// label 把日期分组的起始日转换成后台使用的日期、周范围、月份或年份。
func (p statisticsPeriod) label(start string) string {
	switch p.name {
	case "week":
		const layout = "2006-01-02"
		monday, err := time.Parse(layout, start)
		if err == nil {
			return start + " 至 " + monday.AddDate(0, 0, 6).Format(layout)
		}
	case "month":
		return start[:7]
	case "year":
		return start[:4]
	}
	return start
}
