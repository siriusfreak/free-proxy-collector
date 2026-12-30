package json

import (
	"encoding/json"
	"os"
)

type Marshallable interface {
	MarshalJSON() ([]byte, error)
}

type Pusher[T Marshallable] struct {
	results  []T
	fileName string
}

func New[T Marshallable](fileName string) *Pusher[T] {
	return &Pusher[T]{fileName: fileName}
}

func (p *Pusher[T]) Add(result ...T) {
	p.results = append(p.results, result...)
}

func (p *Pusher[T]) Dump() error {
	r, err := json.Marshal(p.results)
	if err != nil {
		return err
	}
	return os.WriteFile(p.fileName, r, 0644)
}
