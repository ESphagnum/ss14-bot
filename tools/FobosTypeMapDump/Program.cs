using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetSerializer;

const string defaultContentCommit = "6bc1d4c1476ff80aea62ad6a4e483c87de2896a4";
const string defaultRobustCommit = "26575cdb37178f55f33ac40e277770e3c0e9784b";

var options = ParseArgs(args);
var assemblyDir = Path.GetFullPath(options.GetValueOrDefault("assembly-dir")
    ?? throw new ArgumentException("--assembly-dir is required"));
if (!Directory.Exists(assemblyDir))
    throw new DirectoryNotFoundException(assemblyDir);

var files = Directory.GetFiles(assemblyDir, "*.dll", SearchOption.TopDirectoryOnly);
var filesByName = files.ToDictionary(
    x => Path.GetFileNameWithoutExtension(x),
    x => x,
    StringComparer.OrdinalIgnoreCase);

AssemblyLoadContext.Default.Resolving += (_, name) =>
{
    if (name.Name is not null && filesByName.TryGetValue(name.Name, out var path))
        return AssemblyLoadContext.Default.LoadFromAssemblyPath(path);
    return null;
};

var assemblies = new List<Assembly>();
foreach (var path in files.OrderBy(Path.GetFileName, StringComparer.Ordinal))
{
    var simpleName = Path.GetFileNameWithoutExtension(path);
    if (!IsEngineOrContentAssembly(simpleName))
        continue;

    var alreadyLoaded = AssemblyLoadContext.Default.Assemblies.FirstOrDefault(
        a => string.Equals(a.GetName().Name, simpleName, StringComparison.OrdinalIgnoreCase));
    var assembly = alreadyLoaded ?? AssemblyLoadContext.Default.LoadFromAssemblyPath(path);
    assemblies.Add(assembly);
}

var robustShared = assemblies.SingleOrDefault(a => a.GetName().Name == "Robust.Shared")
    ?? throw new InvalidOperationException("Robust.Shared.dll was not found in --assembly-dir");
var robustServer = assemblies.SingleOrDefault(a => a.GetName().Name == "Robust.Server")
    ?? throw new InvalidOperationException("Robust.Server.dll was not found in --assembly-dir");

var serverReflectionManagerType = robustServer.GetType(
    "Robust.Server.Reflection.ServerReflectionManager",
    throwOnError: true)!;
var reflectionManager = Activator.CreateInstance(serverReflectionManagerType)
    ?? throw new InvalidOperationException("Could not instantiate ServerReflectionManager");

var loadAssemblies = serverReflectionManagerType.GetMethod(
    "LoadAssemblies",
    BindingFlags.Instance | BindingFlags.Public,
    binder: null,
    types: [typeof(IEnumerable<Assembly>)],
    modifiers: null)
    ?? throw new MissingMethodException(serverReflectionManagerType.FullName, "LoadAssemblies(IEnumerable<Assembly>)");
loadAssemblies.Invoke(reflectionManager, [assemblies]);

var netSerializableAttribute = robustShared.GetType(
    "Robust.Shared.Serialization.NetSerializableAttribute",
    throwOnError: true)!;
var findAttributedTypes = serverReflectionManagerType.GetMethods(BindingFlags.Instance | BindingFlags.Public)
    .Single(m => m.Name == "FindTypesWithAttribute" && m.IsGenericMethodDefinition && m.GetParameters().Length == 0)
    .MakeGenericMethod(netSerializableAttribute);
var roots = ((IEnumerable<Type>?) findAttributedTypes.Invoke(reflectionManager, null))
    ?? throw new InvalidOperationException("ReflectionManager returned no NetSerializable types");

// Match RobustSerializer.Initialize() exactly: invariant FullName ordering, then always-serializable math types.
var types = roots.OrderBy(t => t.FullName, StringComparer.InvariantCulture).ToList();
var vector2i = assemblies.Select(a => a.GetType("Robust.Shared.Maths.Vector2i", false))
    .FirstOrDefault(t => t is not null)
    ?? throw new InvalidOperationException("Robust.Shared.Maths.Vector2i was not found");
types.Add(vector2i);
types.Add(typeof(System.Numerics.Vector2));

var customSerializerNames = new[]
{
    "Robust.Shared.Serialization.RobustMappedStringSerializer",
    "Robust.Shared.Serialization.NetMathSerializer",
    "Robust.Shared.Serialization.NetBitArraySerializer",
    "Robust.Shared.Serialization.NetComponentDeltaStateSerializer",
    "Robust.Shared.Serialization.NetFormattedStringSerializer",
    "Robust.Shared.Serialization.NetUnsafeFloatSerializer"
};
if (options.ContainsKey("safe-floats"))
    customSerializerNames = [.. customSerializerNames, "Robust.Shared.Serialization.NetSafeFloatSerializer"];

var customSerializers = customSerializerNames.Select(name =>
{
    var type = robustShared.GetType(name, throwOnError: true)!;
    var instance = Activator.CreateInstance(type, nonPublic: true)
        ?? throw new InvalidOperationException($"Could not instantiate {name}");
    return instance as ITypeSerializer
        ?? throw new InvalidOperationException($"{name} does not implement NetSerializer.ITypeSerializer");
}).ToArray();

var settings = new Settings { CustomTypeSerializers = customSerializers };
var serializer = new Serializer(types, settings);
var typeMap = serializer.GetTypeMap();
var runtimeMap = typeof(Serializer).GetField("m_runtimeTypeMap", BindingFlags.Instance | BindingFlags.NonPublic)!
    .GetValue(serializer)!;
var runtimeMapItem = runtimeMap.GetType().GetProperty("Item")!;
var getIndirectData = typeof(Serializer).GetMethod("GetIndirectData", BindingFlags.Instance | BindingFlags.NonPublic)!;
var typeDataType = runtimeMapItem.PropertyType;
var typeSerializerProperty = typeDataType.GetProperty("TypeSerializer")!;
var canCallDirectProperty = typeDataType.GetProperty("CanCallDirect")!;

object GetTypeData(Type type) => runtimeMapItem.GetValue(runtimeMap, [type])!;
bool IsDirect(Type type)
{
    var indirect = getIndirectData.Invoke(serializer, [type])!;
    var registeredType = (Type) typeDataType.GetProperty("Type")!.GetValue(indirect)!;
    return registeredType == type;
}

var schemas = typeMap
    .OrderBy(kvp => kvp.Value)
    .Select(kvp =>
    {
        var type = kvp.Key;
        var id = kvp.Value;
        var typeData = GetTypeData(type);
        var typeSerializer = typeSerializerProperty.GetValue(typeData)!;
        var serializerName = typeSerializer.GetType().FullName ?? typeSerializer.GetType().Name;
        var fields = serializerName.EndsWith(".GenericSerializer", StringComparison.Ordinal)
            ? GetSerializableFields(type).Select(field => new
            {
                name = field.Name,
                type = field.FieldType.AssemblyQualifiedName,
                full_name = field.FieldType.FullName,
                direct = IsDirect(field.FieldType),
                field_type_is_sealed = field.FieldType.IsSealed
            }).ToArray()
            : [];

        var deltaFields = serializerName.EndsWith(".NetComponentDeltaStateSerializer", StringComparison.Ordinal)
            ? type.GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)
                .Select(field => new
                {
                    Field = field,
                    Attribute = field.GetCustomAttributes().FirstOrDefault(a =>
                        a.GetType().FullName == "Robust.Shared.GameObjects.NetworkedDeltaFieldAttribute")
                })
                .Where(x => x.Attribute is not null)
                .Select(x => new
                {
                    name = x.Field.Name,
                    type = x.Field.FieldType.AssemblyQualifiedName,
                    full_name = x.Field.FieldType.FullName,
                    index = (int) x.Attribute!.GetType().GetProperty("Index")!.GetValue(x.Attribute)!,
                    direct = x.Field.FieldType.IsSealed
                })
                .OrderBy(x => x.index)
                .ToArray()
            : [];

        Type? elementType = type.IsArray
            ? type.GetElementType()
            : type.IsGenericType ? type.GetGenericArguments().FirstOrDefault() : null;

        var enumUnderlying = type.IsEnum ? Enum.GetUnderlyingType(type) : null;
        var subtypes = ((ITypeSerializer) typeSerializer).GetSubtypes(type)
            .Select(t => t.AssemblyQualifiedName ?? t.FullName ?? t.Name).ToArray();
        return new TypeSchema
        {
            Id = id,
            FullName = type.FullName ?? type.Name,
            AssemblyQualifiedName = type.AssemblyQualifiedName ?? type.FullName ?? type.Name,
            Assembly = type.Assembly.GetName().Name ?? "",
            Serializer = serializerName,
            CanCallDirect = (bool) canCallDirectProperty.GetValue(typeData)!,
            IsValueType = type.IsValueType,
            IsArray = type.IsArray,
            IsEnum = type.IsEnum,
            IsSealed = type.IsSealed,
            ElementType = elementType?.AssemblyQualifiedName,
            ElementFullName = elementType?.FullName,
            Subtypes = subtypes,
            EnumUnderlyingType = enumUnderlying?.AssemblyQualifiedName,
            Fields = fields,
            DeltaFields = deltaFields
        };
    })
    .ToArray();

var hashManifest = new MemoryStream();
serializer.GetHashManifest(hashManifest, writeNewlines: true);
var hashLines = System.Text.Encoding.UTF8.GetString(hashManifest.ToArray())
    .Split('\n', StringSplitOptions.RemoveEmptyEntries);

var manifest = new Manifest
{
    Format = "ss14-netserializer-type-map-v1",
    Target = new TargetInfo
    {
        ContentRepository = "dead-space-server/dead-space-14",
        ContentCommit = options.GetValueOrDefault("content-commit") ?? defaultContentCommit,
        RobustToolboxRepository = "dead-space-server/RobustToolbox",
        RobustToolboxCommit = options.GetValueOrDefault("robusttoolbox-commit") ?? defaultRobustCommit,
        NetSerializerPackage = "SpaceWizards.NetSerializer",
        NetSerializerVersion = "1.1.1",
        FloatPolicy = options.ContainsKey("safe-floats") ? "safe" : "unsafe",
        AssemblyDirectory = assemblyDir,
        Assemblies = assemblies.Select(a => a.GetName().Name ?? "").Order(StringComparer.Ordinal).ToArray()
    },
    SerializerSha256 = serializer.GetSHA256(),
    RootTypes = types.Select(t => t.AssemblyQualifiedName ?? t.FullName ?? t.Name).ToArray(),
    HashManifest = hashLines,
    Types = schemas
};

var outputPath = Path.GetFullPath(options.GetValueOrDefault("output") ?? "fobos-netserializer-map.json");
Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
var json = JsonSerializer.Serialize(manifest, new JsonSerializerOptions
{
    WriteIndented = true,
    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
});
File.WriteAllText(outputPath, json);
Console.WriteLine($"Serializer SHA256: {manifest.SerializerSha256}");
Console.WriteLine($"Root NetSerializable types: {types.Count}");
Console.WriteLine($"NetSerializer type map entries: {schemas.Length}");
Console.WriteLine($"Manifest: {outputPath}");

static bool IsEngineOrContentAssembly(string name)
{
    if (!(name.StartsWith("Robust.", StringComparison.Ordinal) ||
          name.StartsWith("Content.", StringComparison.Ordinal)))
        return false;
    return !name.Contains(".Client", StringComparison.Ordinal) &&
           !name.Contains(".Tests", StringComparison.Ordinal) &&
           !name.Contains(".IntegrationTests", StringComparison.Ordinal) &&
           !name.Contains(".Benchmarks", StringComparison.Ordinal) &&
           !name.Contains(".Testing", StringComparison.Ordinal);
}

static IEnumerable<FieldInfo> GetSerializableFields(Type type)
{
    if (type.BaseType is not null)
        foreach (var field in GetSerializableFields(type.BaseType))
            yield return field;

    foreach (var field in type.GetFields(
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.DeclaredOnly)
        .Where(f => (f.Attributes & FieldAttributes.NotSerialized) == 0)
        .OrderBy(f => f.Name, StringComparer.Ordinal))
        yield return field;
}

static Dictionary<string, string?> ParseArgs(string[] args)
{
    var result = new Dictionary<string, string?>(StringComparer.Ordinal);
    for (var i = 0; i < args.Length; i++)
    {
        if (!args[i].StartsWith("--", StringComparison.Ordinal))
            throw new ArgumentException($"Unexpected argument: {args[i]}");
        var key = args[i][2..];
        if (key == "safe-floats")
        {
            result[key] = "true";
            continue;
        }
        if (++i >= args.Length)
            throw new ArgumentException($"Missing value for --{key}");
        result[key] = args[i];
    }
    return result;
}

sealed class Manifest
{
    public string Format { get; set; } = "";
    public TargetInfo Target { get; set; } = new();
    public string SerializerSha256 { get; set; } = "";
    public string[] RootTypes { get; set; } = [];
    public string[] HashManifest { get; set; } = [];
    public TypeSchema[] Types { get; set; } = [];
}

sealed class TargetInfo
{
    public string ContentRepository { get; set; } = "";
    public string ContentCommit { get; set; } = "";
    public string RobustToolboxRepository { get; set; } = "";
    public string RobustToolboxCommit { get; set; } = "";
    public string NetSerializerPackage { get; set; } = "";
    public string NetSerializerVersion { get; set; } = "";
    public string FloatPolicy { get; set; } = "";
    public string AssemblyDirectory { get; set; } = "";
    public string[] Assemblies { get; set; } = [];
}

sealed class TypeSchema
{
    public uint Id { get; set; }
    public string FullName { get; set; } = "";
    public string AssemblyQualifiedName { get; set; } = "";
    public string Assembly { get; set; } = "";
    public string Serializer { get; set; } = "";
    public bool CanCallDirect { get; set; }
    public bool IsValueType { get; set; }
    public bool IsArray { get; set; }
    public bool IsEnum { get; set; }
    public bool IsSealed { get; set; }
    public string? ElementType { get; set; }
    public string? ElementFullName { get; set; }
    public string[] Subtypes { get; set; } = [];
    public string? EnumUnderlyingType { get; set; }
    public object[] Fields { get; set; } = [];
    public object[] DeltaFields { get; set; } = [];
}
