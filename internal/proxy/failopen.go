/*
Copyright (c) 2018-2023 Kuba Gretzky. All rights reserved.

This source file is derived from evilginx2 (https://github.com/kgretzky/evilginx2)
core/http_proxy.go body read/restore around OnResponse mutation. Originally a
modified version of bettercap (https://github.com/bettercap/bettercap). Credits
go to Simone Margaritelli (@evilsocket) for providing awesome piece of code!
*/

package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

func snapshotBody(resp *http.Response) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		restoreBody(resp, raw)
		return raw, err
	}
	enc := resp.Header.Get("Content-Encoding")
	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			restoreBody(resp, raw)
			return raw, err
		}
		decoded, err := io.ReadAll(gr)
		_ = gr.Close()
		if err != nil {
			restoreBody(resp, raw)
			return raw, err
		}
		resp.Header.Del("Content-Encoding")
		restoreBody(resp, decoded)
		return decoded, nil
	default:
		restoreBody(resp, raw)
		return raw, nil
	}
}

func restoreBody(resp *http.Response, body []byte) {
	if resp == nil {
		return
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	resp.Header.Del("Transfer-Encoding")
}

func withFailOpen(resp *http.Response, orig []byte, budget time.Duration, fn func() error) {
	start := time.Now()
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("response mutation panic, fail-open", "panic", rec)
			restoreBody(resp, orig)
		}
	}()
	if err := fn(); err != nil {
		slog.Warn("response mutation error, fail-open", "err", err)
		restoreBody(resp, orig)
		return
	}
	if budget > 0 && time.Since(start) > budget {
		slog.Warn("rewrite budget exceeded, fail-open", "budget", budget)
		restoreBody(resp, orig)
	}
}
