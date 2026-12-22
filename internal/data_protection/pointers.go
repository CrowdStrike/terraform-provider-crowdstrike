package dataprotection

// ptrOrNil returns a pointer to v, or nil for the zero value, so omitempty still drops it as it did when gofalcon used value fields.
func ptrOrNil[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}

	return &v
}

// valueOf returns *p, or the zero value for nil.
func valueOf[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}

	return *p
}
