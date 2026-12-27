using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Np05jControlCenterUi.Services;

namespace Np05jControlCenterUi;

public sealed partial class MainWindow : Window
{
    private readonly Np05jBridge _bridge = new();
    private string _section = "power";

    public MainWindow()
    {
        InitializeComponent();
        NavView.SelectedItem = NavView.MenuItems[0];
        _ = LoadSectionAsync("power");
    }

    private void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is NavigationViewItem item && item.Tag is string tag)
        {
            _section = tag;
            _ = LoadSectionAsync(tag);
        }
    }

    private async Task LoadSectionAsync(string tag)
    {
        ActionPanel.Children.Clear();
        switch (tag)
        {
            case "power":
                SectionTitle.Text = "Power & Profile";
                AddButton("Auto", "profile auto");
                AddButton("Eco", "profile eco");
                AddButton("Balance", "profile balance");
                AddButton("Rise", "profile rise");
                AddButton("Diablo", "profile diablo");
                TelemetryText.Text = await _bridge.RunAsync("status");
                break;
            case "fan":
                SectionTitle.Text = "Fan & Charge";
                AddButton("Fan Auto", "fan auto");
                AddButton("Fan 60%", "fan 60");
                AddButton("Fan 100%", "fan 100");
                AddButton("Bypass ON", "charge bypass on");
                AddButton("Bypass OFF", "charge bypass off");
                AddButton("Limit 80%", "charge limit 80");
                AddButton("Batt Refresh", "battery refresh");
                TelemetryText.Text = await _bridge.RunAsync("status");
                break;
            case "display":
                SectionTitle.Text = "Display & Touch";
                AddButton("60 Hz", "display hz 60");
                AddButton("120 Hz", "display hz 120");
                AddButton("144 Hz", "display hz 144");
                AddButton("165 Hz", "display hz 165");
                AddButton("Game Touch ON", "touch game on");
                AddButton("Game Touch OFF", "touch game off");
                TelemetryText.Text = await _bridge.RunAsync("status");
                break;
            case "rgb":
                SectionTitle.Text = "RGB & Haptics";
                AddButton("RGB Off", "rgb off");
                AddButton("Solid Red", "rgb solid");
                AddButton("Rainbow", "rgb rainbow");
                AddButton("Gaming", "rgb gaming");
                AddButton("Click", "haptics click");
                AddButton("Double", "haptics double");
                TelemetryText.Text = await _bridge.RunAsync("status");
                break;
            case "audio":
                SectionTitle.Text = "Audio & Camera";
                AddButton("Speaker", "audio speaker");
                AddButton("Game Audio", "audio game");
                AddButton("Re-Arm Amp", "audio rearm");
                AddButton("Camera Diag", "cam-diag");
                TelemetryText.Text = await _bridge.RunAsync("cam-diag");
                break;
            case "diag":
                SectionTitle.Text = "USB & UEFI Diag";
                AddButton("UCM-Auto (6)", "usb-role ucm");
                AddButton("Host (1)", "usb-role host");
                AddButton("Function (2)", "usb-role function");
                AddButton("Refresh Diag", "uefi-diag");
                TelemetryText.Text = await _bridge.RunAsync("uefi-diag") + "\n" + await _bridge.RunAsync("usb-role status");
                break;
        }
    }

    private void AddButton(string label, string args)
    {
        var btn = new Button { Content = label };
        btn.Click += async (_, _) =>
        {
            StatusText.Text = $"Running: np05jctl {args} ...";
            var output = await _bridge.RunAsync(args);
            StatusText.Text = output.Split('\n').FirstOrDefault() ?? "Done";
            await LoadSectionAsync(_section);
        };
        ActionPanel.Children.Add(btn);
    }
}
