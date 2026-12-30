// Package client — 从 torrc OnionServices 启动托管洋葱服务。
package client

import (
	"context"
	"fmt"

	"github.com/opd-ai/go-tor/pkg/circuit"
	"github.com/opd-ai/go-tor/pkg/onion"
)

// 同一目录的多个端口共用一个身份，离线和联网启动遵循相同的配置顺序。
func (c *Client) configuredOnionServices() []*onion.ServiceConfig {
	byDir := map[string]*onion.ServiceConfig{}
	var services []*onion.ServiceConfig
	for _, osvc := range c.config.OnionServices {
		if osvc.ServiceDir == "" || osvc.VirtualPort == 0 {
			continue
		}
		sc, ok := byDir[osvc.ServiceDir]
		if !ok {
			sc = &onion.ServiceConfig{
				DataDirectory:      osvc.ServiceDir,
				TorKeyFormat:       true,
				Ports:              map[int]string{},
				PortTargets:        map[int][]string{},
				NumIntroPoints:     3,
				PoWDefensesEnabled: osvc.PoWDefensesEnabled,
			}
			byDir[osvc.ServiceDir] = sc
			services = append(services, sc)
		}
		sc.Ports[osvc.VirtualPort] = osvc.TargetAddr
		sc.PortTargets[osvc.VirtualPort] = append(sc.PortTargets[osvc.VirtualPort], osvc.TargetAddr)
		sc.MaxStreams = osvc.MaxStreams
		sc.MaxStreamsCloseCircuit = osvc.MaxStreamsCloseCircuit
		if osvc.PoWDefensesEnabled {
			sc.PoWDefensesEnabled = true
		}
	}
	return services
}

// DisableNetwork 仍需准备身份，但不能选择介绍点或发布描述符。
func (c *Client) prepareOfflineOnionIdentities() error {
	var ids []string
	for _, sc := range c.configuredOnionServices() {
		p, err := onion.NewServicePersistence(sc.DataDirectory, c.logger)
		if err == nil {
			var id string
			id, err = p.PrepareTorServiceID()
			ids = append(ids, id)
		}
		if err != nil {
			return fmt.Errorf("离线初始化洋葱服务目录 %s 失败: %w", sc.DataDirectory, err)
		}
	}
	if c.controller != nil {
		c.controlServer.EnableOnionControl(ids)
	}
	return nil
}

// startConfiguredOnionServices 按 Config.OnionServices（HiddenServiceDir/Port）启动托管。
func (c *Client) startConfiguredOnionServices(ctx context.Context) error {
	if c == nil || c.config == nil || len(c.config.OnionServices) == 0 {
		return nil
	}
	for _, sc := range c.configuredOnionServices() {
		svc, err := c.startOnionService(ctx, sc)
		if err != nil {
			return fmt.Errorf("启动洋葱服务 %s 失败: %w", sc.DataDirectory, err)
		}
		c.hostedMu.Lock()
		c.hostedServices = append(c.hostedServices, svc)
		c.hostedMu.Unlock()
	}
	return nil
}

// 由控制口为每个临时服务提供独立的取消信号，删除服务不会关闭整个客户端。
func (c *Client) hostEphemeralOnion(ctx context.Context, sc *onion.ServiceConfig) error {
	svc, err := c.startOnionService(ctx, sc)
	if err != nil {
		if ctx.Err() == nil {
			c.logger.Warn("临时洋葱服务启动失败，稍后重试")
		}
		return err
	}
	<-ctx.Done()
	return svc.Stop()
}

// 静态和临时身份共用相同的选路、介绍点和 BEGIN_DIR 上传配置。
func (c *Client) startOnionService(ctx context.Context, sc *onion.ServiceConfig) (*onion.Service, error) {
	if c.pathSelector == nil || c.circuitMgr == nil || c.directory == nil {
		return nil, fmt.Errorf("托管服务需要目录、选路器和电路管理器")
	}

	networkRelays, err := c.directory.HostingRelays(ctx)
	if err != nil {
		return nil, err
	}
	introCandidates := onion.IntroPointCandidatesFromRelays(networkRelays)
	if len(introCandidates) == 0 {
		return nil, fmt.Errorf("共识中缺少可用的介绍点")
	}

	builder := circuit.NewBuilder(c.circuitMgr, c.logger)
	builder.SetCCParams(circuit.CCParamsFromConsensus(c.directory.LastConsensusParams()))
	c.attachORTrafficCount(builder)
	begindir := onion.NewBegindirFetcher(builder, c.logger)
	begindir.SetRelays(networkRelays)
	begindir.SetMicrodescLoader(c.directory)
	begindir.SetVanguards(c.vanguards, c.guardManager)
	sc.CircuitBuilder = builder
	sc.DescriptorUpload = c.eventServer().ReportOnionUpload
	sc.PathSelector = c.pathSelector
	sc.Vanguards = c.vanguards
	sc.GuardManager = c.guardManager
	sc.MicrodescLoader = c.directory
	sc.Begindir = begindir
	sc.NetworkRelays = networkRelays
	sc.SharedRandCurrent, sc.SharedRandPrevious = c.directory.SharedRandomValues()
	sc.HSDirRing = onion.HSDirRingParamsFromConsensus(c.directory.LastConsensusParams())
	svc, err := onion.NewService(sc, c.logger)
	if err != nil {
		return nil, err
	}
	if err := svc.Start(ctx, introCandidates); err != nil {
		return nil, err
	}
	return svc, nil
}
