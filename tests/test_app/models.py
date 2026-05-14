from django.db import models


class FakeTenant(models.Model):
    """Stand-in tenant model used by the django-zatca test suite.

    Lets the package's swappable ``ZATCA_TENANT_MODEL`` FK resolve without
    importing a real host application.
    """
    name = models.CharField(max_length=255)

    class Meta:
        app_label = "test_app"

    def __str__(self) -> str:
        return self.name
