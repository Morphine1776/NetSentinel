using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using NetSentinel.Data;
using NetSentinel.Pages;
using NetSentinel.Pages.Devices;
using NetSentinel.Services;

namespace NetSentinel.Tests;

public class DeviceEditSaveTests
{
    [Fact]
    public async Task Editing_with_the_route_id_updates_the_same_device_and_clears_unchecked_overrides()
    {
        await using var db = await NewDatabaseAsync();
        var original = await AddDeviceAsync(db, "fw", "10.1.1.1", port: 1161, alertOnHa: false);
        var page = new EditModel(db, new DeviceAdminService(db))
        {
            Input = new DeviceInput
            {
                Id = null,
                Name = "fw",
                Host = "10.1.1.1",
                Location = "FMC",
                Enabled = true
            },
            Policy = new PolicyForm()
        };

        var result = await page.OnPostAsync(original.Id);

        Assert.IsType<Microsoft.AspNetCore.Mvc.RedirectResult>(result);
        Assert.Equal(1, await db.Devices.CountAsync());
        var saved = await db.Devices.SingleAsync();
        Assert.Equal(original.Id, saved.Id);
        Assert.Null(saved.Port);
        Assert.Null(saved.AlertOnHaChange);
        Assert.Null(saved.Community);
        Assert.Null(saved.Version);

        var catalog = await PolicyStore.LoadAsync(db);
        var form = PolicyStore.FormFrom(PolicyStore.FromDevice(saved), catalog.Resolve(saved));
        Assert.False(form.UsePort);
        Assert.False(form.UseAlertOnHaChange);
    }

    [Fact]
    public async Task Override_round_trip_turns_a_field_on_and_then_back_off()
    {
        await using var db = await NewDatabaseAsync();
        var original = await AddDeviceAsync(db, "fw", "10.1.1.1");
        var page = new EditModel(db, new DeviceAdminService(db))
        {
            Input = DeviceInputFor(original),
            Policy = new PolicyForm
            {
                UsePort = true,
                Port = 1161,
                UseAlertOnHaChange = true,
                AlertOnHaChange = false
            }
        };

        await page.OnPostAsync(original.Id);
        var pinned = await db.Devices.SingleAsync();
        Assert.Equal(original.Id, pinned.Id);
        Assert.Equal(1161, pinned.Port);
        Assert.Equal(false, pinned.AlertOnHaChange);

        page.Policy = new PolicyForm();
        await page.OnPostAsync(original.Id);

        Assert.Equal(1, await db.Devices.CountAsync());
        var cleared = await db.Devices.SingleAsync();
        Assert.Equal(original.Id, cleared.Id);
        Assert.Null(cleared.Port);
        Assert.Null(cleared.AlertOnHaChange);
        var catalog = await PolicyStore.LoadAsync(db);
        var form = PolicyStore.FormFrom(PolicyStore.FromDevice(cleared), catalog.Resolve(cleared));
        Assert.False(form.UsePort);
        Assert.False(form.UseAlertOnHaChange);
        Assert.Equal(161, form.Port);
        Assert.True(form.AlertOnHaChange);
    }

    [Fact]
    public async Task Adding_a_device_still_inserts_when_there_is_no_route_id()
    {
        await using var db = await NewDatabaseAsync();
        await AddDeviceAsync(db, "fw", "10.1.1.1");
        var page = new EditModel(db, new DeviceAdminService(db))
        {
            Input = new DeviceInput { Name = "edge", Host = "10.2.2.2", Location = "MDF", Enabled = true },
            Policy = new PolicyForm()
        };

        await page.OnPostAsync(null);

        Assert.Equal(2, await db.Devices.CountAsync());
        Assert.Equal(new[] { "edge", "fw" }, await db.Devices.OrderBy(device => device.Name).Select(device => device.Name).ToListAsync());
    }

    [Fact]
    public async Task Location_and_global_saves_update_the_existing_rows()
    {
        await using var db = await NewDatabaseAsync();
        await AddDeviceAsync(db, "fw", "10.1.1.1");
        var beforeDevices = await db.Devices.CountAsync();
        var beforePolicies = await db.Policies.CountAsync();
        var page = new PoliciesModel(db)
        {
            LocationKey = "FMC",
            LocationForm = new PolicyForm
            {
                UsePort = true,
                Port = 1161,
                UseAlertOnHaChange = true,
                AlertOnHaChange = false
            }
        };

        await page.OnPostLocationAsync();
        var location = await db.Policies.SingleAsync(policy => policy.Scope == "location" && policy.LocationKey == "FMC");
        Assert.Equal(1161, location.Port);
        Assert.Equal(false, location.AlertOnHaChange);

        page.LocationForm = new PolicyForm();
        await page.OnPostLocationAsync();
        location = await db.Policies.SingleAsync(policy => policy.Scope == "location" && policy.LocationKey == "FMC");
        Assert.Null(location.Port);
        Assert.Null(location.AlertOnHaChange);

        page.GlobalForm = new PolicyForm
        {
            Version = "V2C",
            Community = "public",
            V3AuthProtocol = "None",
            V3PrivProtocol = "None",
            Port = 161,
            PollIntervalSeconds = 60,
            TimeoutMs = 2000,
            Retries = 1,
            IfSyntax = "glob",
            MatchName = true,
            MatchDescr = true,
            MatchAlias = true,
            AlertOnHaChange = false
        };
        await page.OnPostGlobalAsync();

        var global = await db.Policies.SingleAsync(policy => policy.Scope == "global");
        Assert.Equal(false, global.AlertOnHaChange);
        Assert.Equal(beforeDevices, await db.Devices.CountAsync());
        Assert.Equal(beforePolicies, await db.Policies.CountAsync());
    }

    private static async Task<AppDbContext> NewDatabaseAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-edit-" + Guid.NewGuid().ToString("n") + ".db");
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path}").Options;
        var db = new AppDbContext(options);
        await db.Database.EnsureCreatedAsync();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Snmp:TimeoutMs"] = "2000",
            ["Snmp:Retries"] = "1"
        }).Build();
        await DbInitializer.SeedAsync(db, configuration);
        return db;
    }

    private static async Task<Device> AddDeviceAsync(AppDbContext db, string name, string host, int? port = null, bool? alertOnHa = null)
    {
        var now = DateTime.UtcNow;
        var device = new Device
        {
            Name = name,
            Host = host,
            Location = "FMC",
            Port = port,
            AlertOnHaChange = alertOnHa,
            CreatedAt = now,
            UpdatedAt = now
        };
        db.Devices.Add(device);
        await db.SaveChangesAsync();
        await PolicyStore.EnsureLocationsAsync(db);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        return device;
    }

    private static DeviceInput DeviceInputFor(Device device) => new()
    {
        Id = null,
        Name = device.Name,
        Host = device.Host,
        Location = device.Location,
        Enabled = true
    };
}
