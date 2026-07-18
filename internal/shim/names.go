package shim

var names = []string{"rm", "git", "curl", "wget", "npm", "npx", "pip", "pipx", "cargo", "sh", "bash"}

func Names() []string {
	result := make([]string, len(names))
	copy(result, names)
	return result
}

func IsShimName(name string) bool {
	for _, candidate := range names {
		if name == candidate {
			return true
		}
	}
	return false
}
