using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection;

namespace DtlsUdpBlazorApp.Services
{
    /// <summary>
    /// 自定义CircuitHandler，用于管理Blazor连接生命周期
    /// </summary>
    public class UdpCircuitHandler : CircuitHandler
    {
        private readonly ILogger<UdpCircuitHandler> _logger;
        private static readonly Dictionary<string, Circuit> _circuits = new Dictionary<string, Circuit>();
        private readonly IServiceProvider _serviceProvider;
        
        // 使用属性来延迟获取UDP服务，避免循环依赖
        private UdpCommunicationService _udpService => _serviceProvider.GetRequiredService<UdpCommunicationService>();

        public UdpCircuitHandler(ILogger<UdpCircuitHandler> logger, IServiceProvider serviceProvider)
        {
            _logger = logger;
            _serviceProvider = serviceProvider;
        }

        /// <summary>
        /// 当电路被创建时调用
        /// </summary>
        public override async Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken)
        {
            _circuits[circuit.Id] = circuit;
            _logger.LogInformation($"电路已打开: {circuit.Id}");
            await base.OnCircuitOpenedAsync(circuit, cancellationToken);
        }

        /// <summary>
        /// 当电路被关闭时调用
        /// </summary>
        public override async Task OnCircuitClosedAsync(Circuit circuit, CancellationToken cancellationToken)
        {
            _circuits.Remove(circuit.Id);
            _logger.LogInformation($"电路已关闭: {circuit.Id}");
            
            // 当所有客户端断开连接时，可以选择停止服务器
            if (_circuits.Count == 0)
            {
                _logger.LogInformation("所有客户端断开连接，清理UDP资源");
                // 注意：这里不自动停止服务器，而是让用户手动控制
                // await _udpService.StopServerAsync();
            }
            
            await base.OnCircuitClosedAsync(circuit, cancellationToken);
        }

        /// <summary>
        /// 当电路发生断开连接时调用
        /// </summary>
        public override Task OnConnectionDownAsync(Circuit circuit, CancellationToken cancellationToken)
        {
            _logger.LogInformation($"连接已断开: {circuit.Id}");
            return base.OnConnectionDownAsync(circuit, cancellationToken);
        }

        /// <summary>
        /// 当电路重新连接时调用
        /// </summary>
        public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
        {
            _logger.LogInformation($"连接已恢复: {circuit.Id}");
            return base.OnConnectionUpAsync(circuit, cancellationToken);
        }

        /// <summary>
        /// 获取当前活动电路数量
        /// </summary>
        public int ActiveCircuits => _circuits.Count;
    }
}