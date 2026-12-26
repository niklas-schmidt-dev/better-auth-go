package betterauth

// MemoryLimiterLen returns the number of counters.
func MemoryLimiterLen(m *MemoryLimiter) int {
	n := 0
	for i := range m.shards {
		n += len(m.shards[i].young) + len(m.shards[i].old)
	}
	return n
}

// RoutePath returns the path of a request below the base path in baseURL.
func RoutePath(path, baseURL string) string { return routePath(path, basePath(baseURL)) }
