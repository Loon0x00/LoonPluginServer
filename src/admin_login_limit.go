package main

import "time"

const (
	adminLoginWindow       = 5 * time.Minute
	adminLoginIPLimit      = 5
	adminLoginAccountLimit = 20
	adminLoginMaxIPs       = 1024
)

type adminLoginFailures struct {
	count int
	until time.Time
}

// adminLoginLimiter 记录登录失败窗口。调用方经现有的登录并发门控串行访问。
type adminLoginLimiter struct {
	byIP    map[string]adminLoginFailures
	account adminLoginFailures
}

// retryAfter 返回当前来源或管理员账号需等待的时间，零表示可以验证密码。
func (l *adminLoginLimiter) retryAfter(ip string, knownAccount bool, now time.Time) time.Duration {
	var wait time.Duration
	if current := l.byIP[ip]; current.count >= adminLoginIPLimit {
		wait = max(wait, current.until.Sub(now))
	}
	if knownAccount && l.account.count >= adminLoginAccountLimit {
		wait = max(wait, l.account.until.Sub(now))
	}
	if _, tracked := l.byIP[ip]; !tracked && len(l.byIP) >= adminLoginMaxIPs {
		var earliest time.Time
		for source, current := range l.byIP {
			if !current.until.After(now) {
				delete(l.byIP, source)
			} else if earliest.IsZero() || current.until.Before(earliest) {
				earliest = current.until
			}
		}
		if len(l.byIP) >= adminLoginMaxIPs {
			wait = max(wait, earliest.Sub(now))
		}
	}
	return wait
}

// recordFailure 记录来源失败，只有已配置的用户名参与账号维度计数。
func (l *adminLoginLimiter) recordFailure(ip string, knownAccount bool, now time.Time) {
	if l.byIP == nil {
		l.byIP = make(map[string]adminLoginFailures)
	}
	l.byIP[ip] = l.byIP[ip].incremented(now)
	if knownAccount {
		l.account = l.account.incremented(now)
	}
}

// clearFailures 在登录成功后清除该来源和管理员账号的失败记录。
func (l *adminLoginLimiter) clearFailures(ip string) {
	delete(l.byIP, ip)
	l.account = adminLoginFailures{}
}

// incremented 在当前窗口累计一次失败，过期时开启新窗口。
func (f adminLoginFailures) incremented(now time.Time) adminLoginFailures {
	if !f.until.After(now) {
		f = adminLoginFailures{until: now.Add(adminLoginWindow)}
	}
	f.count++
	return f
}
