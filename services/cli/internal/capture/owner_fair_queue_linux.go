package capture

import (
	"context"
	"fmt"
	"net"
)

const ownerMaxQueuedRequests = 256
const ownerMaxQueuedPerPrincipal = 8

type ownerQueuedRequest struct {
	principal string
	ctx       context.Context
	conn      net.Conn
	cancel    context.CancelFunc
}

type ownerFairQueue struct {
	byPrincipal map[string][]*ownerQueuedRequest
	order       []string
	size        int
}

func (q *ownerFairQueue) enqueue(r *ownerQueuedRequest) error {
	if r == nil || r.principal == "" || r.ctx == nil || r.conn == nil {
		return fmt.Errorf("capture owner request lacks authenticated principal or connection")
	}
	if err := r.ctx.Err(); err != nil {
		return fmt.Errorf("capture owner request cancelled: %w", err)
	}
	if q.size >= ownerMaxQueuedRequests {
		return fmt.Errorf("capture owner request queue is full")
	}
	if len(q.byPrincipal[r.principal]) >= ownerMaxQueuedPerPrincipal {
		return fmt.Errorf("capture owner principal queue is full")
	}
	if q.byPrincipal == nil {
		q.byPrincipal = make(map[string][]*ownerQueuedRequest)
	}
	if len(q.byPrincipal[r.principal]) == 0 {
		q.order = append(q.order, r.principal)
	}
	q.byPrincipal[r.principal] = append(q.byPrincipal[r.principal], r)
	q.size++
	return nil
}

func (q *ownerFairQueue) dequeue() (*ownerQueuedRequest, error) {
	if q.size == 0 {
		return nil, nil
	}
	principal := q.order[0]
	q.order = q.order[1:]
	requests := q.byPrincipal[principal]
	request := requests[0]
	requests[0] = nil
	requests = requests[1:]
	q.size--
	if len(requests) == 0 {
		delete(q.byPrincipal, principal)
	} else {
		q.byPrincipal[principal] = requests
		q.order = append(q.order, principal)
	}
	if err := request.ctx.Err(); err != nil {
		return request, fmt.Errorf("capture owner request cancelled: %w", err)
	}
	return request, nil
}

func (q *ownerFairQueue) remove(request *ownerQueuedRequest) bool {
	if request == nil {
		return false
	}
	requests := q.byPrincipal[request.principal]
	for i, candidate := range requests {
		if candidate != request {
			continue
		}
		copy(requests[i:], requests[i+1:])
		requests[len(requests)-1] = nil
		requests = requests[:len(requests)-1]
		q.size--
		if len(requests) != 0 {
			q.byPrincipal[request.principal] = requests
			return true
		}
		delete(q.byPrincipal, request.principal)
		for j, principal := range q.order {
			if principal == request.principal {
				q.order = append(q.order[:j], q.order[j+1:]...)
				break
			}
		}
		return true
	}
	return false
}
