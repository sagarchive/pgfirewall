package archive

// Mirror is a synchronous secondary durability target. Put must be durable and
// idempotent for the same key/content.
type Mirror interface {
	Put(key string, data []byte) error
}

// RecoveryMirror adds the primitives required for disaster recovery. Keys are
// returned relative to the configured archive prefix and sorted lexicographically.
type RecoveryMirror interface {
	Mirror
	Get(key string) ([]byte, error)
	List(prefix string) ([]string, error)
}
