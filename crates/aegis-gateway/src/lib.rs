pub mod base64;
pub mod controller;
pub mod error;
pub mod kube_client;
pub mod model;
pub mod overlay;
mod status_writer;
pub mod translator;

pub use base64::decode_base64;
pub use controller::{GatewayController, GatewayHooks};
pub use error::GatewayError;
pub use kube_client::{KubeClient, MAX_WATCH_FRAME_BYTES, RawWatchEvent, WatchOutcome};
pub use model::{
    AllowedRoutes, BackendObjectReference, ClusterSnapshot, Condition, Endpoint,
    EndpointConditions, EndpointPort, EndpointSlice, Fraction, GATEWAY_API_GROUP, Gateway,
    GatewayAddress, GatewayClass, GatewayClassSpec, GatewayClassStatus, GatewaySpec,
    GatewaySpecTls, GatewayStatus, GatewayTlsConfig, HttpBackendRef, HttpHeader, HttpHeaderFilter,
    HttpHeaderMatch, HttpPathMatch, HttpPathModifier, HttpQueryParamMatch, HttpRequestMirrorFilter,
    HttpRequestRedirectFilter, HttpRoute, HttpRouteFilter, HttpRouteMatch, HttpRouteRetry,
    HttpRouteRule, HttpRouteSpec, HttpRouteStatus, HttpRouteTimeouts, HttpUrlRewriteFilter,
    KubernetesList, LabelSelector, LabelSelectorRequirement, ListMeta, Listener, ListenerStatus,
    Namespace, NamespacedName, ObjectMeta, ParentReference, ReferenceGrant, ReferenceGrantFrom,
    ReferenceGrantSpec, ReferenceGrantTo, RouteGroupKind, RouteNamespaces, RouteParentStatus,
    Secret, SecretObjectReference, Service, ServicePort, ServiceSpec, WatchEvent,
};
pub use overlay::{GatewayCertificate, GatewayOverlay};
pub use translator::status::{
    GatewayClassStatusPatch, GatewayStatusPatch, HttpRouteStatusPatch, StatusPlan,
};
pub use translator::{TranslationOutput, translate};
