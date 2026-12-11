//go:build !windows

package main

import "errors"

type SystemProxyController struct{}

func NewSystemProxyController() *SystemProxyController { return &SystemProxyController{} }
func (c *SystemProxyController) Supported() bool       { return false }
func (c *SystemProxyController) Enabled() bool         { return false }
func (c *SystemProxyController) RecoverStale(string)   {}
func (c *SystemProxyController) Enable(string) error {
	return errors.New("system proxy auto-configuration is only supported on Windows")
}
func (c *SystemProxyController) Restore() error { return nil }
