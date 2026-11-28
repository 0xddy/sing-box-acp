package vless

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

var tlsRegistry []func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer unsafe.Pointer)

func init() {
	tlsRegistry = append(tlsRegistry, func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer unsafe.Pointer) {
		tlsConn, loaded := N.CastReader[*tls.Conn](conn)
		if !loaded {
			return
		}
		return true, tlsConn.NetConn(), reflect.TypeOf(tlsConn).Elem(), unsafe.Pointer(tlsConn)
	})
}

const xrayChunkSize = 8192

const (
	visionWriteTLS uint32 = iota
	visionWriteSwitching
	visionWriteDirect
	visionWriteFailed
)

// visionFilterResult is a consistent decision for one write. After the
// inspection budget is exhausted the result is immutable in both directions.
type visionFilterResult struct {
	isTLS            bool
	isTLS12orAbove   bool
	enableXTLS       bool
	packetsRemaining int
}

type VisionConn struct {
	net.Conn
	writer       N.VectorisedWriter
	writeAccess  sync.Mutex
	filterAccess sync.Mutex
	finalFilter  atomic.Pointer[visionFilterResult]
	input        *bytes.Reader
	rawInput     *bytes.Buffer
	netConn      net.Conn
	logger       logger.Logger

	userUUID               [16]byte
	isTLS                  bool
	numberOfPacketToFilter int
	isTLS12orAbove         bool
	remainingServerHello   int32
	cipher                 uint16
	enableXTLS             bool
	isPadding              bool
	writeState             atomic.Uint32
	writeHalfClosed        bool
	writeErr               error
	writeUUID              bool
	withinPaddingBuffers   bool
	remainingContent       int
	remainingPadding       int
	currentCommand         byte
	paddingHeader          [5]byte
	paddingHeaderLen       int
	directRead             bool
	readBuf                []byte
	readErr                error
	remainingBuffers       []*buf.Buffer
}

func NewVisionConn(conn net.Conn, tlsConn net.Conn, userUUID [16]byte, logger logger.Logger) (*VisionConn, error) {
	var (
		loaded         bool
		reflectType    reflect.Type
		reflectPointer unsafe.Pointer
		netConn        net.Conn
	)
	for _, tlsCreator := range tlsRegistry {
		loaded, netConn, reflectType, reflectPointer = tlsCreator(tlsConn)
		if loaded {
			break
		}
	}
	if !loaded {
		return nil, E.New("vision: not a valid supported TLS connection: ", reflect.TypeOf(tlsConn))
	}
	input, _ := reflectType.FieldByName("input")
	rawInput, _ := reflectType.FieldByName("rawInput")
	return &VisionConn{
		Conn:     conn,
		writer:   bufio.NewVectorisedWriter(conn),
		input:    (*bytes.Reader)(unsafe.Add(reflectPointer, input.Offset)),
		rawInput: (*bytes.Buffer)(unsafe.Add(reflectPointer, rawInput.Offset)),
		netConn:  netConn,
		logger:   logger,

		userUUID:               userUUID,
		numberOfPacketToFilter: 8,
		remainingServerHello:   -1,
		isPadding:              true,
		writeUUID:              true,
		withinPaddingBuffers:   true,
		remainingContent:       -1,
		remainingPadding:       -1,
	}, nil
}

func (c *VisionConn) hasIncompletePaddingFrame() bool {
	return c.paddingHeaderLen > 0 || c.remainingContent > 0 || c.remainingPadding > 0
}

func (c *VisionConn) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		n = 0
		for len(c.remainingBuffers) > 0 {
			newN, _ := c.remainingBuffers[0].Read(p[n:])
			if c.remainingBuffers[0].IsEmpty() {
				c.remainingBuffers[0].Release()
				c.remainingBuffers = c.remainingBuffers[1:]
			}
			n += newN
			if n == len(p) {
				break
			}
		}
		if n > 0 {
			return n, nil
		}
		if c.readErr != nil {
			err = c.readErr
			c.readErr = nil
			return 0, err
		}
		if c.directRead {
			return c.netConn.Read(p)
		}
		var (
			bufferBytes []byte
			readN       int
			readErr     error
			usedCaller  bool
		)
		if len(p) > xrayChunkSize {
			readN, readErr = c.Conn.Read(p)
			bufferBytes = p[:readN]
			usedCaller = true
		} else {
			if c.readBuf == nil {
				c.readBuf = make([]byte, xrayChunkSize)
			}
			readN, readErr = c.Conn.Read(c.readBuf)
			bufferBytes = c.readBuf[:readN]
		}
		if readN == 0 {
			if readErr == nil {
				continue
			}
			if errors.Is(readErr, io.EOF) && c.hasIncompletePaddingFrame() {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, readErr
		}
		if c.withinPaddingBuffers || c.inspectTLS(nil).packetsRemaining > 0 {
			buffers := c.unPadding(bufferBytes)
			directHandoff := false
			if c.paddingHeaderLen == 0 && c.remainingContent == 0 && c.remainingPadding == 0 {
				if c.currentCommand == commandPaddingEnd {
					c.withinPaddingBuffers = false
					c.remainingContent = -1
					c.remainingPadding = -1
				} else if c.currentCommand == commandPaddingDirect {
					if readErr != nil && !errors.Is(readErr, io.EOF) {
						// Do not transition to raw direct reads when the outer
						// reader also reported a non-EOF error.
						c.withinPaddingBuffers = false
					} else {
						c.withinPaddingBuffers = false
						c.directRead = true
						directHandoff = true

						inputBuffer, drainErr := io.ReadAll(c.input)
						if drainErr != nil {
							buf.ReleaseMulti(buffers)
							return 0, drainErr
						}
						if len(inputBuffer) > 0 {
							buffers = append(buffers, buf.As(inputBuffer))
						}

						rawInputBuffer, drainErr := io.ReadAll(c.rawInput)
						if drainErr != nil {
							buf.ReleaseMulti(buffers)
							return 0, drainErr
						}
						if len(rawInputBuffer) > 0 {
							buffers = append(buffers, buf.As(rawInputBuffer))
						}

						c.logger.Trace("XtlsRead readV")
					}
				} else if c.currentCommand == commandPaddingContinue {
					c.withinPaddingBuffers = true
				} else {
					buf.ReleaseMulti(buffers)
					return 0, E.New("unknown command ", c.currentCommand)
				}
			} else if c.hasIncompletePaddingFrame() {
				c.withinPaddingBuffers = true
			} else {
				c.withinPaddingBuffers = false
			}
			if readErr != nil {
				if directHandoff && errors.Is(readErr, io.EOF) {
					// Outer reader EOF is scoped to the outer reader once direct
					// handoff commits; netConn.Read reports the raw stream EOF.
				} else if errors.Is(readErr, io.EOF) && c.hasIncompletePaddingFrame() {
					c.readErr = io.ErrUnexpectedEOF
				} else {
					c.readErr = readErr
				}
			}
			if c.finalFilter.Load() == nil && len(buffers) > 0 {
				c.inspectTLS(buf.ToSliceMulti(buffers))
			}
			c.remainingBuffers = buffers
			continue
		}
		if readErr != nil {
			c.readErr = readErr
		}
		if usedCaller {
			return readN, nil
		}
		copied := copy(p, bufferBytes)
		if copied < readN {
			c.remainingBuffers = append(c.remainingBuffers, buf.As(bufferBytes[copied:]).ToOwned())
		}
		return copied, nil
	}
}

func (c *VisionConn) Write(p []byte) (n int, err error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.writeHalfClosed {
		return 0, net.ErrClosed
	}
	switch c.writeState.Load() {
	case visionWriteFailed:
		if c.writeErr != nil {
			return 0, c.writeErr
		}
		return 0, net.ErrClosed
	case visionWriteDirect:
		if c.finalFilter.Load() == nil {
			c.inspectTLS([][]byte{p})
		}
		return c.netConn.Write(p)
	}
	filter := c.inspectTLS([][]byte{p})
	if c.isPadding {
		inputLen := len(p)
		buffers := reshapeBuffer(p)
		var (
			specIndex      int
			switchToDirect bool
			endPadding     bool
		)
		for i, buffer := range buffers {
			if filter.isTLS && buffer.Len() > 6 && bytes.Equal(tlsApplicationDataStart, buffer.To(3)) {
				var command byte = commandPaddingEnd
				if filter.enableXTLS {
					switchToDirect = true
					specIndex = i
					command = commandPaddingDirect
				}
				endPadding = true
				buffers[i] = c.padding(buffer, command, filter.isTLS)
				break
			} else if !filter.isTLS12orAbove && filter.packetsRemaining <= 1 {
				endPadding = true
				buffers[i] = c.padding(buffer, commandPaddingEnd, filter.isTLS)
				break
			}
			buffers[i] = c.padding(buffer, commandPaddingContinue, filter.isTLS)
		}
		if switchToDirect {
			if !c.writeState.CompareAndSwap(visionWriteTLS, visionWriteSwitching) {
				buf.ReleaseMulti(buffers)
				return 0, net.ErrClosed
			}
			encryptedBuffer := buffers[:specIndex+1]
			remainingBuffers := buffers[specIndex+1:]
			encryptedLen := buf.LenMulti(encryptedBuffer)
			err = c.writer.WriteVectorised(encryptedBuffer)
			if err != nil {
				buf.ReleaseMulti(remainingBuffers)
				c.writeErr = err
				c.writeState.Store(visionWriteFailed)
				// Abort the underlying transport so a failed or partial direct
				// transition cannot leave either side reading across a torn boundary.
				_ = c.netConn.Close()
				return 0, err
			}
			c.isPadding = false
			c.writer = bufio.NewVectorisedWriter(c.netConn)
			if !c.writeState.CompareAndSwap(visionWriteSwitching, visionWriteDirect) {
				buf.ReleaseMulti(remainingBuffers)
				return 0, net.ErrClosed
			}
			buffers = remainingBuffers
			if len(buffers) > 0 {
				c.logger.Trace("XtlsWrite writeV ", specIndex, " ", encryptedLen, " ", len(buffers))
				time.Sleep(5 * time.Millisecond) // wtf
				if c.writeState.Load() != visionWriteDirect {
					buf.ReleaseMulti(buffers)
					return 0, net.ErrClosed
				}
			}
		}
		if len(buffers) > 0 {
			err = c.writer.WriteVectorised(buffers)
		}
		if err == nil {
			if endPadding {
				c.isPadding = false
			}
			n = inputLen
		}
		return
	}
	return c.Conn.Write(p)
}

// Serialize only the inspection of the initial packets. Never hold this
// mutex over a network operation or use it to serialize full-duplex I/O.
func (c *VisionConn) inspectTLS(buffers [][]byte) visionFilterResult {
	if result := c.finalFilter.Load(); result != nil {
		return *result
	}
	c.filterAccess.Lock()
	defer c.filterAccess.Unlock()
	if c.numberOfPacketToFilter > 0 {
		c.filterTLS(buffers)
	}
	result := visionFilterResult{
		isTLS:            c.isTLS,
		isTLS12orAbove:   c.isTLS12orAbove,
		enableXTLS:       c.enableXTLS,
		packetsRemaining: c.numberOfPacketToFilter,
	}
	if result.packetsRemaining <= 0 && c.finalFilter.Load() == nil {
		c.finalFilter.Store(&result)
	}
	return result
}

func (c *VisionConn) filterTLS(buffers [][]byte) {
	for _, buffer := range buffers {
		c.numberOfPacketToFilter--
		if len(buffer) > 6 {
			if buffer[0] == 22 && buffer[1] == 3 && buffer[2] == 3 {
				c.isTLS = true
				if buffer[5] == 2 {
					c.isTLS12orAbove = true
					c.remainingServerHello = (int32(buffer[3])<<8 | int32(buffer[4])) + 5
					if len(buffer) >= 79 && c.remainingServerHello >= 79 {
						sessionIdLen := int(buffer[43])
						if len(buffer) >= 43+sessionIdLen+3 {
							cipherSuite := buffer[43+sessionIdLen+1 : 43+sessionIdLen+3]
							c.cipher = uint16(cipherSuite[0])<<8 | uint16(cipherSuite[1])
						}
					} else {
						c.logger.Trace("XtlsFilterTls short server hello, tls 1.2 or older? ", len(buffer), " ", c.remainingServerHello)
					}
				}
			} else if bytes.Equal(tlsClientHandShakeStart, buffer[:2]) && buffer[5] == 1 {
				c.isTLS = true
				c.logger.Trace("XtlsFilterTls found tls client hello! ", len(buffer))
			}
		}
		if c.remainingServerHello > 0 {
			end := int(c.remainingServerHello)
			if end > len(buffer) {
				end = len(buffer)
			}
			c.remainingServerHello -= int32(end)
			if bytes.Contains(buffer[:end], tls13SupportedVersions) {
				cipher, ok := tls13CipherSuiteDic[c.cipher]
				if ok && cipher != "TLS_AES_128_CCM_8_SHA256" {
					c.enableXTLS = true
				}
				c.logger.Trace("XtlsFilterTls found tls 1.3! ", len(buffer), " ", c.cipher, " ", c.enableXTLS)
				c.numberOfPacketToFilter = 0
				return
			} else if c.remainingServerHello == 0 {
				c.logger.Trace("XtlsFilterTls found tls 1.2! ", len(buffer))
				c.numberOfPacketToFilter = 0
				return
			}
		}
		if c.numberOfPacketToFilter == 0 {
			c.logger.Trace("XtlsFilterTls stop filtering ", len(buffer))
		}
	}
}

func (c *VisionConn) padding(buffer *buf.Buffer, command byte, isTLS bool) *buf.Buffer {
	contentLen := 0
	paddingLen := 0
	if buffer != nil {
		contentLen = buffer.Len()
	}
	if contentLen < 900 && isTLS {
		l, _ := rand.Int(rand.Reader, big.NewInt(500))
		paddingLen = int(l.Int64()) + 900 - contentLen
	} else {
		l, _ := rand.Int(rand.Reader, big.NewInt(256))
		paddingLen = int(l.Int64())
	}
	var bufferLen int
	if c.writeUUID {
		bufferLen += 16
	}
	bufferLen += 5
	if buffer != nil {
		bufferLen += buffer.Len()
	}
	bufferLen += paddingLen
	newBuffer := buf.NewSize(bufferLen)
	if c.writeUUID {
		common.Must1(newBuffer.Write(c.userUUID[:]))
		c.writeUUID = false
	}
	common.Must1(newBuffer.Write([]byte{command, byte(contentLen >> 8), byte(contentLen), byte(paddingLen >> 8), byte(paddingLen)}))
	if buffer != nil {
		common.Must1(newBuffer.Write(buffer.Bytes()))
		buffer.Release()
	}
	newBuffer.Extend(paddingLen)
	c.logger.Trace("XtlsPadding ", contentLen, " ", paddingLen, " ", command)
	return newBuffer
}

func (c *VisionConn) unPadding(buffer []byte) []*buf.Buffer {
	var bufferIndex int
	if c.remainingContent == -1 && c.remainingPadding == -1 {
		if len(buffer) >= 21 && bytes.Equal(c.userUUID[:], buffer[:16]) {
			bufferIndex = 16
			c.remainingContent = 0
			c.remainingPadding = 0
			c.currentCommand = 0
		}
	}
	if c.remainingContent == -1 && c.remainingPadding == -1 {
		return []*buf.Buffer{buf.As(buffer).ToOwned()}
	}
	var buffers []*buf.Buffer
	for bufferIndex < len(buffer) {
		if c.remainingContent <= 0 && c.remainingPadding <= 0 {
			if c.currentCommand == 1 {
				buffers = append(buffers, buf.As(buffer[bufferIndex:]).ToOwned())
				break
			} else {
				headerLen := copy(c.paddingHeader[c.paddingHeaderLen:], buffer[bufferIndex:])
				c.paddingHeaderLen += headerLen
				bufferIndex += headerLen
				if c.paddingHeaderLen < len(c.paddingHeader) {
					break
				}
				c.paddingHeaderLen = 0
				c.currentCommand = c.paddingHeader[0]
				c.remainingContent = int(c.paddingHeader[1])<<8 | int(c.paddingHeader[2])
				c.remainingPadding = int(c.paddingHeader[3])<<8 | int(c.paddingHeader[4])
				c.logger.Trace("Xtls Unpadding new block ", bufferIndex, " ", c.remainingContent, " padding ", c.remainingPadding, " ", c.currentCommand)
			}
		} else if c.remainingContent > 0 {
			end := c.remainingContent
			if end > len(buffer)-bufferIndex {
				end = len(buffer) - bufferIndex
			}
			buffers = append(buffers, buf.As(buffer[bufferIndex:bufferIndex+end]).ToOwned())
			c.remainingContent -= end
			bufferIndex += end
		} else {
			end := c.remainingPadding
			if end > len(buffer)-bufferIndex {
				end = len(buffer) - bufferIndex
			}
			c.remainingPadding -= end
			bufferIndex += end
		}
		if bufferIndex == len(buffer) {
			break
		}
	}
	return buffers
}

func directTCPWriteCloser(conn net.Conn) (*net.TCPConn, bool) {
	current := any(conn)
	for current != nil {
		if tcpConn, ok := current.(*net.TCPConn); ok {
			return tcpConn, true
		}
		replaceable, ok := current.(N.WriterWithUpstream)
		if !ok || !replaceable.WriterReplaceable() {
			return nil, false
		}
		if upstreamWriter, ok := current.(N.WithUpstreamWriter); ok {
			current = upstreamWriter.UpstreamWriter()
			continue
		}
		if upstream, ok := current.(common.WithUpstream); ok {
			current = upstream.Upstream()
			continue
		}
		return nil, false
	}
	return nil, false
}

// TryCloseWrite half-closes the underlying TCP write direction only after this
// Vision connection has committed direct writes on a *net.TCPConn. It returns
// (false, nil) when callers must fall back to a full close.
func (c *VisionConn) TryCloseWrite() (bool, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if c.writeState.Load() != visionWriteDirect {
		return false, nil
	}
	if c.writeHalfClosed {
		return true, nil
	}
	tcpConn, ok := directTCPWriteCloser(c.netConn)
	if !ok {
		return false, nil
	}
	c.writeHalfClosed = true
	return true, tcpConn.CloseWrite()
}

func (c *VisionConn) CloseWrite() error {
	closed, err := c.TryCloseWrite()
	if err != nil {
		return err
	}
	if !closed {
		return c.Close()
	}
	return nil
}

func (c *VisionConn) Close() error {
	for {
		switch state := c.writeState.Load(); state {
		case visionWriteTLS:
			if c.writeState.CompareAndSwap(visionWriteTLS, visionWriteFailed) {
				return c.Conn.Close()
			}
		case visionWriteSwitching, visionWriteDirect:
			if c.writeState.CompareAndSwap(state, visionWriteFailed) {
				return c.netConn.Close()
			}
		default:
			return c.netConn.Close()
		}
	}
}

func (c *VisionConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *VisionConn) Upstream() any {
	return c.Conn
}
