package app

import "example.com/api"

// RunAll calls every working function exported by package api.
func RunAll(v string) (string, int, bool) {
	summary := api.CreateItem(v) + api.ReadItem(v) + api.UpdateItem(v) +
		api.DeleteItem(v) + api.ListItems(v) + api.ExportItem(v)
	return summary, api.CountItems(v), api.ValidateItem(v)
}
