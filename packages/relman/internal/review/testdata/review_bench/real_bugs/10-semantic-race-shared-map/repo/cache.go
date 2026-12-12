package cache

func RecordAsync(items map[string]int, key string, val int) {
	go func() {
		items[key] = val
	}()
}
