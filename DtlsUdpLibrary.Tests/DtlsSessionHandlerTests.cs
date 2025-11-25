using System;
using System.Net;
using System.Threading.Tasks;
using Xunit;

namespace DtlsUdpLibrary.Tests
{
    /// <summary>
    /// 测试DtlsSessionHandler的功能
    /// </summary>
    public class DtlsSessionHandlerTests
    {
        private readonly int _testPort1 = 5560;
        private readonly int _testPort2 = 5561;

        /// <summary>
        /// 测试会话处理器的初始化
        /// </summary>
        [Fact]
        public async Task InitializeAsync_ShouldInitializeCorrectly()
        {
            // Arrange
            using var transport = new DotNettyUdpTransport(_testPort1);
            var handler = new DtlsSessionHandler();

            // Act & Assert
            await handler.InitializeAsync(transport);
            await transport.StartAsync();
            await transport.StopAsync();
            // 如果没有抛出异常，测试通过
        }

        /// <summary>
        /// 测试创建会话和发送消息
        /// </summary>
        [Fact]
        public async Task CreateSessionAndSendMessage_ShouldWorkCorrectly()
        {
            // Arrange
            bool messageReceived = false;
            byte[]? receivedData = null;
            string? receivedSessionId = null;
            
            // 创建两个传输层，模拟客户端和服务器
            using var transport1 = new DotNettyUdpTransport(_testPort1);
            using var transport2 = new DotNettyUdpTransport(_testPort2);
            
            // 创建两个会话处理器
            var handler1 = new DtlsSessionHandler();
            var handler2 = new DtlsSessionHandler();
            
            // 设置消息接收事件
            handler2.MessageReceived += (sender, e) =>
            {
                messageReceived = true;
                receivedData = e.Data;
                receivedSessionId = e.SessionId;
            };

            // 初始化处理器
            await handler1.InitializeAsync(transport1);
            await handler2.InitializeAsync(transport2);
            
            // 启动传输层
            await transport1.StartAsync();
            await transport2.StartAsync();
            
            try
            {
                // 创建会话
                var sessionId = "test-session-1";
                var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, _testPort2);
                var session = await handler1.CreateSessionAsync(remoteEndpoint, sessionId);
                
                // 等待握手完成
                await Task.Delay(500);
                
                // 发送消息
                byte[] testData = new byte[] { 1, 2, 3, 4, 5 };
                await handler1.SendAsync(sessionId, testData);
                
                // 等待消息接收
                await Task.Delay(500);
                
                // Assert
                Assert.True(messageReceived, "消息未被接收");
                Assert.NotNull(receivedData);
                Assert.NotNull(receivedSessionId);
                Assert.StartsWith("passive_", receivedSessionId); // 被动会话ID前缀
            }
            finally
            {
                // 清理资源
                await transport1.StopAsync();
                await transport2.StopAsync();
            }
        }

        /// <summary>
        /// 测试被动接收会话功能
        /// </summary>
        [Fact]
        public async Task PassiveSessionCreation_ShouldWorkCorrectly()
        {
            // Arrange
            bool sessionCreated = false;
            string? createdSessionId = null;
            
            // 创建两个传输层
            using var transport1 = new DotNettyUdpTransport(_testPort1);
            using var transport2 = new DotNettyUdpTransport(_testPort2);
            
            // 创建会话处理器
            var handler1 = new DtlsSessionHandler();
            var handler2 = new DtlsSessionHandler();
            
            // 设置会话状态变更事件
            handler2.SessionStatusChanged += (sender, e) =>
            {
                if (e.NewStatus == SessionStatus.Established && e.OldStatus != SessionStatus.Established)
                {
                    sessionCreated = true;
                    createdSessionId = e.SessionId;
                }
            };

            // 初始化处理器
            await handler1.InitializeAsync(transport1);
            await handler2.InitializeAsync(transport2);
            
            // 启动传输层
            await transport1.StartAsync();
            await transport2.StartAsync();
            
            try
            {
                // 主动创建会话连接到被动端
                var sessionId = "test-session-passive";
                var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, _testPort2);
                var session = await handler1.CreateSessionAsync(remoteEndpoint, sessionId);
                
                // 等待被动会话创建
                await Task.Delay(1000);
                
                // Assert
                Assert.True(sessionCreated, "被动会话未创建");
                Assert.NotNull(createdSessionId);
                Assert.StartsWith("passive_", createdSessionId);
                
                // 验证被动会话可以接收消息
                bool messageReceived = false;
                handler2.MessageReceived += (sender, e) =>
                {
                    messageReceived = true;
                };
                
                // 发送测试消息
                await handler1.SendAsync(sessionId, new byte[] { 1, 2, 3 });
                await Task.Delay(500);
                
                Assert.True(messageReceived, "被动会话未收到消息");
            }
            finally
            {
                // 清理资源
                await transport1.StopAsync();
                await transport2.StopAsync();
            }
        }

        /// <summary>
        /// 测试会话关闭功能
        /// </summary>
        [Fact]
        public async Task CloseSessionAsync_ShouldCloseSessionCorrectly()
        {
            // Arrange
            bool sessionClosed = false;
            
            // 创建传输层
            using var transport = new DotNettyUdpTransport(_testPort1);
            var handler = new DtlsSessionHandler();
            
            // 设置会话状态变更事件
            handler.SessionStatusChanged += (sender, e) =>
            {
                if (e.NewStatus == SessionStatus.Closed)
                {
                    sessionClosed = true;
                }
            };

            // 初始化处理器
            await handler.InitializeAsync(transport);
            await transport.StartAsync();
            
            try
            {
                // 创建测试会话
                var sessionId = "test-session-close";
                var remoteEndpoint = new IPEndPoint(IPAddress.Loopback, _testPort2);
                var session = await handler.CreateSessionAsync(remoteEndpoint, sessionId);
                
                // 关闭会话
                await handler.CloseSessionAsync(sessionId);
                
                // 等待会话关闭
                await Task.Delay(500);
                
                // Assert
                Assert.True(sessionClosed, "会话未关闭");
            }
            finally
            {
                // 清理资源
                await transport.StopAsync();
            }
        }
    }
}