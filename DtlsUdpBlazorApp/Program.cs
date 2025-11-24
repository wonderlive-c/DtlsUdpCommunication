using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.Server.Circuits;
using DtlsUdpBlazorApp.Data;
using DtlsUdpBlazorApp.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorPages();
builder.Services.AddServerSideBlazor();
builder.Services.AddSingleton<WeatherForecastService>();

// 注册UDP通信服务
builder.Services.AddSingleton<UdpCommunicationService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<UdpCommunicationService>());

// 注册P2P UDP通信服务
builder.Services.AddSingleton<P2PUdpCommunicationService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<P2PUdpCommunicationService>());

// 注册证书管理服务
builder.Services.AddSingleton<CertificateManagerService>();

// 注册电路处理器
builder.Services.AddScoped<CircuitHandler, UdpCircuitHandler>();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

//app.UseHttpsRedirection();

app.UseStaticFiles();

app.UseRouting();

app.MapBlazorHub();
app.MapFallbackToPage("/_Host");

app.Run();
