using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CommunityToolkit.Mvvm.Messaging;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Tempest.ExploitEngine;
using Tempest.ExploitEngine.Metasploit;
using Tempest.ScanningEngine;
using Tempest.ScanningEngine.Nmap;
using Windows.Web.AtomPub;

namespace Tempest.Core;

internal partial class ScanWorkspace : ObservableObject
{

    private Orchestrator? _orchestrator;
    public ObservableCollection<HostViewModel> Hosts { get; } = [];
    public ObservableCollection<ServiceViewModel> Services { get; } = [];
    public ObservableCollection<ExploitViewModel> Exploits { get; } = [];

    [ObservableProperty] 
    private HostViewModel? _selectedHost;

    [ObservableProperty] 
    private ExploitViewModel? _selectedExploit;
    
    [ObservableProperty] 
    private ServiceViewModel? _selectedService;

    [ObservableProperty]
    private string? _statusMessage = "Wake Up Neo";

    [ObservableProperty]
    private string? _targetIpAddresses = "10.15.229.12";

    [ObservableProperty]
    private string? _metasploitUrl = "http://localhost:8081";

    [ObservableProperty]
    private string? _thisMachineIp = "10.15.229.199";

    partial void OnSelectedHostChanged(HostViewModel? oldValue, HostViewModel? newValue)
    {
        if (EqualityComparer<HostViewModel>.Default.Equals(oldValue, newValue))
        {
            return;
        }

        _orchestrator.FindModulesForHostAsync2(newValue.Source);

    }

    partial void OnSelectedServiceChanged(ServiceViewModel? oldValue, ServiceViewModel? newValue)
    {
        if (EqualityComparer<ServiceViewModel>.Default.Equals(oldValue, newValue))
        {
            return;
        }

        Exploits.Clear();

        FetchModuleDetailsForService(newValue);

    }

    private async Task FetchModuleDetailsForService(ServiceViewModel service)
    {
        var moduleDetails = await _orchestrator!.FindModulesForPortAsync(service.Source);
        foreach (var (module, info) in moduleDetails.GroupBy(m => m.Module.Fullname).Select(g => g.First()))
        {
            Exploits.Add(new ExploitViewModel
            {
                Module = module,
                CveId = " ",
                Port = 0, // exploits by default don't have port info
                Description = info.Description ?? "No description avialable",
                ValidationState = _orchestrator.GetExploitValidationStatusForHost(SelectedHost!.Source, module)
            });
        }
    }  

    [RelayCommand]
    private async Task StartScanAsync()
    {
        if (string.IsNullOrEmpty(TargetIpAddresses))
        {
            StatusMessage = "Add a target IP address or range";
            return;

        }

        if (string.IsNullOrEmpty(MetasploitUrl))
        {
            StatusMessage = "You need to specify the Metasploit URL";
            return;
        }

        if (string.IsNullOrEmpty(ThisMachineIp))
        {
            StatusMessage = "You need to add this machine's IP";
            return;
        }

        StatusMessage = "Starting scan ...";

        _orchestrator ??= new Orchestrator(MetasploitUrl, ThisMachineIp);

        var targets = TargetIpAddresses.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var results = await _orchestrator.ScanAsync(targets);
        foreach (var host in results.Keys)
        {
            Hosts.Add(new HostViewModel(host));
        }
        SelectedHost = Hosts.FirstOrDefault();
        StatusMessage =  $"Detected {Hosts.Count} host(s).";

    }

    [RelayCommand]
    private async Task CaptureHostAsync()
    {
        if (SelectedService == null)
        {
            StatusMessage = "You must select a service first ...";
            return;
        }

        if (SelectedHost == null)
        {
            StatusMessage = "You must select a host to capture ...";
            return;
        }

        try
        {

            var sessionId = await _orchestrator.CaptureHostOnPortAsync(SelectedHost.Source, SelectedService.Source);
            if (string.IsNullOrEmpty(sessionId))
            {
                StatusMessage = $"Unable to estabilish active session on host: {SelectedHost.IpAddress}";
                return;
            }
            // time to open command window
            StatusMessage = "Successfully estabilished session on the host";
            var message = new OpenCommandWindowMessage(SelectedHost.IpAddress, sessionId);
            WeakReferenceMessenger.Default.Send(message);
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error occurred when trying to capture host: {SelectedHost.IpAddress}. Error: {ex.Message}";
        }


    }

    [RelayCommand]
    private async Task RunExploitAsync()
    {
        if (SelectedExploit == null)
        {
            StatusMessage = "You must select an exploit first ...";
            return;
        }

        if (SelectedService == null)
        {
            StatusMessage = "You must select a service first ...";
            return;
        }

        if (SelectedHost == null)
        {
            StatusMessage = "You must select a host to capture ...";
            return;
        }

        try
        {

            StatusMessage = $"Running Exploit: {SelectedExploit.Name}";
            var runResult = await _orchestrator.ExecuteModuleAndQueryResults(SelectedHost.Source, SelectedService.Source, SelectedExploit.Module);
            SelectedExploit.ValidationState = runResult ? ExploitValidationState.Successful : ExploitValidationState.Failed;
            StatusMessage = "Exploit run completed";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error opccured when running exploit. Error: {ex.Message}";
        }

    }
}

internal sealed class HostViewModel(NmapHost source)
{
    public NmapHost Source { get; } = source;
    public string IpAddress => Source.IpAddress;
    public string Hostname => Source.Hostname;
    public string OperatingSystem => string.IsNullOrWhiteSpace(Source.OperatingSystem) ? "Unknown" : Source.OperatingSystem;
    public string Uptime => Source.Uptime ?? "Unknown";
    public ObservableCollection<ServiceViewModel> Services { get; } = new(source.OpenPorts.Select(p => new ServiceViewModel(p)));
}

internal sealed class ServiceViewModel(NmapPort port)
{
    public NmapPort Source { get; } = port;
    public int Port => port.PortNumber;
    public string Protocol => port.Protocol;
    public string Name => port.ServiceName;
    public string Version => string.Join(" ", new[] { port.Product, port.Version }.Where(s => !string.IsNullOrWhiteSpace(s)));
}

internal partial class ExploitViewModel: ObservableObject
{
    public required MetasploitModule Module { get; init; }
    public string Name => Module.Name;
    public string ModulePath => Module.Fullname;
    public string Rank => Module.Rank;
    public string CveId { get; init; } = "";
    public string Description { get; init; } = "";
    public int Port { get; init; }
    public bool CanExecute => true;


    [ObservableProperty]
    private ExploitValidationState _validationState = ExploitValidationState.NotValidated;
}
