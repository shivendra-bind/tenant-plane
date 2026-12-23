from django.contrib.auth.models import AbstractUser


class User(AbstractUser):
    """Custom global user model for the SaaS example consumer."""
