package cleanup

import (
	"fmt"
	"os"
)

// RemoveTemp deletes the specified path.
func RemoveTemp(path string, extra interface{}) {
	_ = os.Remove(path)
	fmt.Println(extra)
}
