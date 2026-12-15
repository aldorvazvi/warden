package analyzers

type Analyzer interface {
	Analyze(path string) (bool, error)
}
