resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "omp-sbx" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "omp-sbx" }
}

resource "aws_subnet" "public" {
  for_each = { for i, az in local.azs : az => i }

  vpc_id                  = aws_vpc.main.id
  availability_zone       = each.key
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, each.value)
  map_public_ip_on_launch = false

  tags = { Name = "omp-sbx-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = { Name = "omp-sbx" }
}

resource "aws_route_table_association" "public" {
  for_each = aws_subnet.public

  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# Free gateway endpoint: S3 traffic stays off the internet path, and it is the
# bucket's access boundary for host roles (storage.tf denies them elsewhere).
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.public.id]

  tags = { Name = "omp-sbx-s3" }
}

# No rules: nothing may use the default security group.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id
}

# No ingress at all; access is SSM Session Manager only. Egress is open because
# pentest targets are arbitrary; omp-sbx's per-run firewall enforces scope.
resource "aws_security_group" "host" {
  name        = "omp-sbx-host"
  description = "omp-sbx hosts: no ingress, all egress"
  vpc_id      = aws_vpc.main.id

  # Empty list (not omitted) makes Terraform remove any rule added out of band.
  ingress = []

  egress {
    description = "All egress; omp-sbx enforces engagement scope"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "omp-sbx-host" }
}
