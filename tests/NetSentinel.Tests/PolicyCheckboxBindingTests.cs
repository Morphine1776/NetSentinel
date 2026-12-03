using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Mvc.ModelBinding.Binders;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;

namespace NetSentinel.Tests;

public class PolicyCheckboxBindingTests
{
    [Theory]
    [InlineData(new[] { "true", "false" }, true)]
    [InlineData(new[] { "false" }, false)]
    [InlineData(new[] { "true" }, true)]
    public async Task Checkbox_binds_the_first_posted_value(string[] values, bool expected)
    {
        var form = new FormCollection(new Dictionary<string, StringValues>
        {
            ["Flag"] = new StringValues(values)
        });
        var provider = new FormValueProvider(BindingSource.Form, form, System.Globalization.CultureInfo.InvariantCulture);
        var action = new ActionContext(new DefaultHttpContext(), new RouteData(), new ActionDescriptor());
        var metadata = new EmptyModelMetadataProvider().GetMetadataForType(typeof(bool));
        var binding = DefaultModelBindingContext.CreateBindingContext(action, provider, metadata, bindingInfo: null, modelName: "Flag");
        await new SimpleTypeModelBinder(typeof(bool), NullLoggerFactory.Instance).BindModelAsync(binding);
        Assert.Equal(expected, Assert.IsType<bool>(binding.Result.Model));
    }
}
