from django.urls import include, path

from . import views

urlpatterns = [
    path("auth/", include("cross_auth.django.urls")),
    path("accounts/", include("django.contrib.auth.urls")),
    path("private/", views.private, name="private"),
    path("remember/", views.remember),
    path("sessions/", views.sessions),
    path("api/me", views.me),
    path("api/login", views.api_login),
    path("api/wrapped-login", views.wrapped_login),
    path("api/careful-login", views.careful_login),
    path("api/two-logins", views.two_logins),
    path("api/signal-login", views.signal_login),
    path("async-login", views.async_login),
    path("verified/", views.two_factor_only),
    path("recent/", views.recently_authenticated),
    path("sign-in/code/", views.own_verify_page, name="own_verify"),
    path("", views.home, name="home"),
]
