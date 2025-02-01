import argparse
import boto3
import os
from datetime import datetime, timedelta, timezone
from read_profiles import generate_basic_info, read_profiles_from_csv
from number_format import format_number, format_bytes
from tabulate import tabulate
from collections import defaultdict


parser = argparse.ArgumentParser(description='Get information about AWS infrastructure size.')
parser.add_argument('--input-file', default='workspace/aws-profiles.csv',
                    help='Input CSV file. Default: workspace/aws-profiles.csv')

args = parser.parse_args()

input_csv_filepath = os.path.expanduser(args.input_file)


def get_ec2_running_instances_count(clients):
    total_instances = 0
    paginator = clients['ec2'].get_paginator('describe_instances')

    for page in paginator.paginate(
        Filters=[
            {
                'Name': 'instance-state-name',
                'Values': ['running']
            }
        ]
    ):
        total_instances += sum(
            len(reservation['Instances'])
            for reservation in page['Reservations']
        )

    return total_instances


def get_ec2_created_instances_count(clients):
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)

    response = clients['cloudwatch'].get_metric_statistics(
        Namespace='AWS/Usage',
        MetricName='CallCount',
        Dimensions=[
            {'Name': 'Type', 'Value': 'API'},
            {'Name': 'Resource', 'Value': 'RunInstances'},
            {'Name': 'Service', 'Value': 'EC2'},
            {'Name': 'Class', 'Value': 'None'}
        ],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,  # 30 dias em segundos
        Statistics=['Sum']
    )

    if not response['Datapoints']:
        return 0

    monthly_calls = [point['Sum'] for point in response['Datapoints']]
    return round(sum(monthly_calls) / len(monthly_calls), 2) if monthly_calls else 0


def get_vcpu_usage(clients, service, purchase_type='OnDemand'):
    """Get average vCPU usage for a service (EC2 or Fargate) and purchase type (OnDemand or Spot)"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)
    
    response = clients['cloudwatch'].get_metric_statistics(
        Namespace='AWS/Usage',
        MetricName='ResourceCount',
        Dimensions=[
            {'Name': 'Type', 'Value': 'Resource'},
            {'Name': 'Resource', 'Value': 'vCPU'},
            {'Name': 'Service', 'Value': service},
            {'Name': 'Class', 'Value': purchase_type}
        ],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,  # 30 dias em segundos
        Statistics=['Average']
    )
    
    if not response['Datapoints']:
        return 0
    
    monthly_averages = [point['Average'] for point in response['Datapoints']]
    return round(sum(monthly_averages) / len(monthly_averages), 2) if monthly_averages else 0


def get_compute_metrics(clients):
    return {
        'ec2_running_instances': get_ec2_running_instances_count(clients),
        'ec2_created_instances': get_ec2_created_instances_count(clients),
        'ec2_ondemand_vcpu': get_vcpu_usage(clients, 'EC2', 'Standard/OnDemand'),
        'ec2_spot_vcpu': get_vcpu_usage(clients, 'EC2', 'Standard/Spot'),
        'fargate_ondemand_vcpu': get_vcpu_usage(clients, 'Fargate', 'Standard/OnDemand'),
        'fargate_spot_vcpu': get_vcpu_usage(clients, 'Fargate', 'Standard/Spot')
    }


def get_ecs_running_tasks_count(clients):
    total_tasks = 0

    try:
        # Listar todos os clusters usando paginator
        clusters = []
        cluster_paginator = clients['ecs'].get_paginator('list_clusters')
        for page in cluster_paginator.paginate():
            clusters.extend(page['clusterArns'])

        if not clusters:
            return 0

        # Obter detalhes dos serviços em cada cluster
        for cluster in clusters:
            services_paginator = clients['ecs'].get_paginator('list_services')
            for page in services_paginator.paginate(cluster=cluster):
                if not page['serviceArns']:
                    continue

                services = clients['ecs'].describe_services(
                    cluster=cluster,
                    services=page['serviceArns']
                )['services']

                for service in services:
                    if service['status'] == 'ACTIVE':
                        total_tasks += service['runningCount']

        return total_tasks
    except clients['ecs'].exceptions.ClientError:
        return 0


def get_ecs_created_tasks_count(clients):
    """Get average number of created tasks for the last 12 months"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)

    response = clients['cloudwatch'].get_metric_statistics(
        Namespace='AWS/Usage',
        MetricName='CallCount',
        Dimensions=[
            {'Name': 'Type', 'Value': 'API'},
            {'Name': 'Resource', 'Value': 'RunTask'},  # Mudado de CreateService para RunTask
            {'Name': 'Service', 'Value': 'ECS'},
            {'Name': 'Class', 'Value': 'None'}
        ],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,  # 30 dias em segundos
        Statistics=['Sum']
    )
    
    if not response['Datapoints']:
        return 0
    
    monthly_calls = [point['Sum'] for point in response['Datapoints']]
    return round(sum(monthly_calls) / len(monthly_calls), 2) if monthly_calls else 0


def get_container_metrics(clients):
    """Collect current container count for container services"""
    return {
        'ecs_running_tasks': get_ecs_running_tasks_count(clients),
        'ecs_created_tasks': get_ecs_created_tasks_count(clients)
    }


def get_lambda_functions_count(clients):
    """Get total number of Lambda functions"""
    functions = []
    paginator = clients['lambda'].get_paginator('list_functions')

    for page in paginator.paginate():
        functions.extend(page['Functions'])

    return len(functions)


def get_lambda_invocations(clients):
    """Get average monthly Lambda invocations for the last 12 months"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)

    response = clients['cloudwatch'].get_metric_statistics(
        Namespace='AWS/Lambda',
        MetricName='Invocations',
        Dimensions=[],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,  # 30 dias em segundos
        Statistics=['Sum']
    )

    if not response['Datapoints']:
        return 0

    monthly_sums = [point['Sum'] for point in response['Datapoints']]
    return round(sum(monthly_sums) / len(monthly_sums), 2) if monthly_sums else 0


def get_lambda_metrics(clients):
    """Collect metrics related to Lambda functions"""
    return {
        'lambda_functions': get_lambda_functions_count(clients),
        'lambda_invocations': get_lambda_invocations(clients)
    }


def get_rds_instances_count(clients):
    instances = clients['rds'].describe_db_instances()['DBInstances']
    # Filtrar apenas instâncias RDS (mysql, postgres, oracle, sqlserver, mariadb)
    rds_instances = [
        instance for instance in instances
        if instance['Engine'] not in ['docdb', 'neptune']
    ]
    return len(rds_instances)


def get_documentdb_instances_count(clients):
    try:
        instances = clients['rds'].describe_db_instances()['DBInstances']
        # Filtrar apenas instâncias DocumentDB
        docdb_instances = [
            instance for instance in instances
            if instance['Engine'] == 'docdb'
        ]
        total_instances = len(docdb_instances)
        return total_instances
    except clients['rds'].exceptions.ClientError:
        return 0


def get_neptune_instances_count(clients):
    try:
        instances = clients['rds'].describe_db_instances()['DBInstances']
        # Filtrar apenas instâncias Neptune
        neptune_instances = [
            instance for instance in instances
            if instance['Engine'] == 'neptune'
        ]
        total_instances = len(neptune_instances)
        return total_instances
    except clients['rds'].exceptions.ClientError:
        return 0


def get_elasticache_instances_count(clients):
    clusters = clients['elasticache'].describe_cache_clusters()['CacheClusters']
    return len(clusters)


def get_memorydb_instances_count(clients):
    try:
        clusters = clients['memorydb'].describe_clusters()['Clusters']
        return len(clusters)
    except clients['memorydb'].exceptions.ClientError:
        return 0


def get_rds_connections(clients):
    """Get average database connections for the last 12 months"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)

    response = clients['cloudwatch'].get_metric_statistics(
        Namespace="AWS/RDS",
        MetricName="DatabaseConnections",
        Dimensions=[],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,  # 30 dias em segundos
        Statistics=['Sum']
    )
    
    if not response['Datapoints']:
        return 0
    
    monthly_averages = [point['Sum'] for point in response['Datapoints']]
    return round(sum(monthly_averages) / len(monthly_averages), 2) if monthly_averages else 0


def get_database_metrics(clients):
    """Collect current instance count and connection metrics for all managed database services"""
    return {
        'rds_instances': get_rds_instances_count(clients),
        'documentdb_instances': get_documentdb_instances_count(clients),
        'neptune_instances': get_neptune_instances_count(clients),
        'elasticache_instances': get_elasticache_instances_count(clients),
        'memorydb_instances': get_memorydb_instances_count(clients),
        'rds_connections': get_rds_connections(clients)
    }


def get_alb_requests(clients):
    """Get average monthly requests for ALBs"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)
    total_requests = 0

    # Listar todos os ALBs
    paginator = clients['elbv2'].get_paginator('describe_load_balancers')
    for page in paginator.paginate():
        for lb in page['LoadBalancers']:
            if lb['Type'] != 'application':
                continue

            # Extrair a parte final do ARN para usar como dimensão
            lb_dimension = '/'.join(lb['LoadBalancerArn'].split('/')[-3:])

            response = clients['cloudwatch'].get_metric_statistics(
                Namespace='AWS/ApplicationELB',
                MetricName='RequestCount',
                Dimensions=[
                    {
                        'Name': 'LoadBalancer',
                        'Value': lb_dimension
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=2592000,  # 30 dias em segundos
                Statistics=['Sum']
            )

            if not response['Datapoints']:
                continue

            monthly_sums = [point['Sum'] for point in response['Datapoints']]
            total_requests += sum(monthly_sums) / len(monthly_sums) if monthly_sums else 0

    return round(total_requests, 2)


def get_cloudfront_requests(clients):
    """Get average monthly requests for CloudFront from us-east-1 region"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)
    total_requests = 0

    # Criar um client específico para CloudWatch na região us-east-1
    cloudwatch_global = clients['session'].client('cloudwatch', region_name='us-east-1')

    # Listar todas as distribuições
    paginator = clients['cloudfront'].get_paginator('list_distributions')
    for page in paginator.paginate():
        for distribution in page['DistributionList'].get('Items', []):
            response = cloudwatch_global.get_metric_statistics(
                Namespace='AWS/CloudFront',
                MetricName='Requests',
                Dimensions=[
                    {
                        'Name': 'DistributionId',
                        'Value': distribution['Id']
                    },
                    {
                        'Name': 'Region',
                        'Value': 'Global'
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=2592000,  # 30 dias em segundos
                Statistics=['Sum']
            )

            if not response['Datapoints']:
                continue

            monthly_sums = [point['Sum'] for point in response['Datapoints']]
            total_requests += sum(monthly_sums) / len(monthly_sums) if monthly_sums else 0

    return round(total_requests, 2)


def get_apigateway_requests(clients):
    """Get average monthly requests for API Gateway"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)

    response = clients['cloudwatch'].get_metric_statistics(
        Namespace='AWS/ApiGateway',
        MetricName='Count',
        Dimensions=[],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,
        Statistics=['Sum']
    )

    if not response['Datapoints']:
        return 0

    monthly_sums = [point['Sum'] for point in response['Datapoints']]
    return round(sum(monthly_sums) / len(monthly_sums), 2) if monthly_sums else 0


def get_alb_bytes(clients):
    """Get average monthly processed bytes for ALBs"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)
    total_bytes = 0

    paginator = clients['elbv2'].get_paginator('describe_load_balancers')
    for page in paginator.paginate():
        for lb in page['LoadBalancers']:
            if lb['Type'] != 'application':
                continue

            lb_dimension = '/'.join(lb['LoadBalancerArn'].split('/')[-3:])

            response = clients['cloudwatch'].get_metric_statistics(
                Namespace='AWS/ApplicationELB',
                MetricName='ProcessedBytes',
                Dimensions=[
                    {
                        'Name': 'LoadBalancer',
                        'Value': lb_dimension
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=2592000,
                Statistics=['Sum']
            )

            if not response['Datapoints']:
                continue

            monthly_sums = [point['Sum'] for point in response['Datapoints']]
            total_bytes += sum(monthly_sums) / len(monthly_sums) if monthly_sums else 0

    return round(total_bytes, 2)


def get_cloudfront_bytes(clients):
    """Get average monthly downloaded bytes for CloudFront from us-east-1 region"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)
    total_bytes = 0

    cloudwatch_global = clients['session'].client('cloudwatch', region_name='us-east-1')
    paginator = clients['cloudfront'].get_paginator('list_distributions')
    
    for page in paginator.paginate():
        for distribution in page['DistributionList'].get('Items', []):
            response = cloudwatch_global.get_metric_statistics(
                Namespace='AWS/CloudFront',
                MetricName='BytesDownloaded',
                Dimensions=[
                    {
                        'Name': 'DistributionId',
                        'Value': distribution['Id']
                    },
                    {
                        'Name': 'Region',
                        'Value': 'Global'
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=2592000,
                Statistics=['Sum']
            )

            if not response['Datapoints']:
                continue

            monthly_sums = [point['Sum'] for point in response['Datapoints']]
            total_bytes += sum(monthly_sums) / len(monthly_sums) if monthly_sums else 0

    return round(total_bytes, 2)


def get_apigateway_bytes(clients):
    """Get average monthly processed bytes for API Gateway"""
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=365)

    response = clients['cloudwatch'].get_metric_statistics(
        Namespace='AWS/ApiGateway',
        MetricName='DataProcessed',
        Dimensions=[],
        StartTime=start_time,
        EndTime=end_time,
        Period=2592000,
        Statistics=['Sum']
    )

    if not response['Datapoints']:
        return 0

    monthly_sums = [point['Sum'] for point in response['Datapoints']]
    return round(sum(monthly_sums) / len(monthly_sums), 2) if monthly_sums else 0


def get_request_metrics(clients):
    """Collect average monthly requests and bytes for all entry points"""
    return {
        'alb_requests': get_alb_requests(clients),
        'cloudfront_requests': get_cloudfront_requests(clients),
        'apigateway_requests': get_apigateway_requests(clients),
        'alb_bytes': get_alb_bytes(clients),
        'cloudfront_bytes': get_cloudfront_bytes(clients),
        'apigateway_bytes': get_apigateway_bytes(clients)
    }


def get_aws_clients(session):
    """Create all necessary AWS clients"""
    return {
        'session': session,
        'ec2': session.client('ec2'),
        'cloudwatch': session.client('cloudwatch'),
        'ecs': session.client('ecs'),
        'rds': session.client('rds'),
        'elasticache': session.client('elasticache'),
        'memorydb': session.client('memorydb'),
        'cloudfront': session.client('cloudfront'),
        'elbv2': session.client('elbv2'),
        'lambda': session.client('lambda')
    }


def get_aws_infrastructure_size_information(profiles):
    counts_by_profile = []
    for profile_info in profiles:
        session = boto3.Session(profile_name=profile_info['profile_name'])
        clients = get_aws_clients(session)

        print(f"Scanning profile: {profile_info['profile_name']}")
        basic_info = generate_basic_info(profile_info)
        
        counts_by_profile.append({
            **basic_info,
            **get_compute_metrics(clients),
            **get_container_metrics(clients),
            **get_lambda_metrics(clients),
            **get_database_metrics(clients),
            **get_request_metrics(clients)
        })

    return counts_by_profile


if __name__ == "__main__":
    profiles = read_profiles_from_csv(input_csv_filepath)
    counts_by_profile = get_aws_infrastructure_size_information(profiles)

    print("\nInfrastructure metrics by account:")
    print("-" * 80)

    for profile in counts_by_profile:
        print(f"\n{profile['profile_prefix']}: {profile['account_id']} ({profile['profile_name']})")
        print("\nCompute Resources:")
        print(f"EC2 running instances: {format_number(profile['ec2_running_instances'])}")
        print(f"EC2 created instances: {format_number(profile['ec2_created_instances'])}")
        print(f"EC2 On-Demand vCPUs: {format_number(profile['ec2_ondemand_vcpu'])}")
        print(f"EC2 Spot vCPUs: {format_number(profile['ec2_spot_vcpu'])}")
        print(f"Fargate On-Demand vCPUs: {format_number(profile['fargate_ondemand_vcpu'])}")
        print(f"Fargate Spot vCPUs: {format_number(profile['fargate_spot_vcpu'])}")

        print("\nContainer Resources:")
        print(f"ECS running tasks: {format_number(profile['ecs_running_tasks'])}")
        print(f"ECS created tasks: {format_number(profile['ecs_created_tasks'])}")

        print("\nLambda Resources:")
        print(f"Lambda Functions: {format_number(profile['lambda_functions'])}")
        print(f"Lambda Invocations: {format_number(profile['lambda_invocations'])}")

        print("\nDatabase Resources:")
        print(f"RDS instances: {format_number(profile['rds_instances'])}")
        print(f"DocumentDB instances: {format_number(profile['documentdb_instances'])}")
        print(f"Neptune instances: {format_number(profile['neptune_instances'])}")
        print(f"ElastiCache instances: {format_number(profile['elasticache_instances'])}")
        print(f"MemoryDB instances: {format_number(profile['memorydb_instances'])}")
        print(f"RDS connections: {format_number(profile['rds_connections'])}")

        print("\nRequest Metrics:")
        print(f"ALB Requests: {format_number(profile['alb_requests'])}")
        print(f"CloudFront Requests: {format_number(profile['cloudfront_requests'])}")
        print(f"API Gateway Requests: {format_number(profile['apigateway_requests'])}")
        print(f"ALB Bytes: {format_bytes(profile['alb_bytes'])}")
        print(f"CloudFront Bytes: {format_bytes(profile['cloudfront_bytes'])}")
        print(f"API Gateway Bytes: {format_bytes(profile['apigateway_bytes'])}")

        print()
        print("-" * 80)

    # Agrupar métricas por profile_prefix
    prefix_metrics = defaultdict(lambda: defaultdict(float))
    basic_information_keys = generate_basic_info(profiles[0]).keys()
    for profile in counts_by_profile:
        prefix = profile['profile_prefix']
        for metric, value in profile.items():
            if metric not in basic_information_keys:
                prefix_metrics[prefix][metric] += value

    # Preparar cabeçalhos das tabelas
    compute_headers = ['Prefix', 'EC2 Running', 'EC2 Created', 'EC2 On-Demand vCPUs', 'EC2 Spot vCPUs', 
                      'Fargate On-Demand vCPUs', 'Fargate Spot vCPUs', 'Total vCPUs']
    compute_table = []

    container_headers = ['Prefix', 'ECS Running Tasks', 'ECS Created Tasks']
    container_table = []

    lambda_headers = ['Prefix', 'Lambda Functions', 'Lambda Invocations']
    lambda_table = []

    database_headers = ['Prefix', 'RDS', 'DocumentDB', 'Neptune', 'ElastiCache', 'MemoryDB', 
                       'RDS Connections', 'Total Instances']
    database_table = []

    requests_headers = ['Prefix', 'ALB Reqs', 'CF Reqs', 'APIGW Reqs', 'Total Reqs',
                       'ALB Bytes', 'CF Bytes', 'APIGW Bytes', 'Total Bytes']
    requests_table = []

    total_row = defaultdict(float)

    for prefix, metrics in prefix_metrics.items():
        # Calcular totais por prefixo
        vcpu_total = (metrics['ec2_ondemand_vcpu'] + metrics['ec2_spot_vcpu'] + 
                     metrics['fargate_ondemand_vcpu'] + metrics['fargate_spot_vcpu'])
        db_total = (metrics['rds_instances'] + metrics['documentdb_instances'] + 
                   metrics['neptune_instances'] + metrics['elasticache_instances'] + 
                   metrics['memorydb_instances'])
        req_total = (metrics['alb_requests'] + metrics['cloudfront_requests'] + 
                    metrics['apigateway_requests'])
        bytes_total = (metrics['alb_bytes'] + metrics['cloudfront_bytes'] + 
                      metrics['apigateway_bytes'])

        # Compute metrics row
        compute_table.append([
            prefix,
            format_number(metrics['ec2_running_instances']),
            format_number(metrics['ec2_created_instances']),
            format_number(metrics['ec2_ondemand_vcpu']),
            format_number(metrics['ec2_spot_vcpu']),
            format_number(metrics['fargate_ondemand_vcpu']),
            format_number(metrics['fargate_spot_vcpu']),
            format_number(vcpu_total)
        ])

        # Container metrics row
        container_table.append([
            prefix,
            format_number(metrics['ecs_running_tasks']),
            format_number(metrics['ecs_created_tasks'])
        ])

        # Lambda metrics row
        lambda_table.append([
            prefix,
            format_number(metrics['lambda_functions']),
            format_number(metrics['lambda_invocations'])
        ])

        # Database metrics row
        database_table.append([
            prefix,
            format_number(metrics['rds_instances']),
            format_number(metrics['documentdb_instances']),
            format_number(metrics['neptune_instances']),
            format_number(metrics['elasticache_instances']),
            format_number(metrics['memorydb_instances']),
            format_number(metrics['rds_connections']),
            format_number(db_total)
        ])

        # Request metrics row
        requests_table.append([
            prefix,
            format_number(metrics['alb_requests']),
            format_number(metrics['cloudfront_requests']),
            format_number(metrics['apigateway_requests']),
            format_number(req_total),
            format_bytes(metrics['alb_bytes']),
            format_bytes(metrics['cloudfront_bytes']),
            format_bytes(metrics['apigateway_bytes']),
            format_bytes(bytes_total)
        ])

        # Acumular totais
        for key, value in metrics.items():
            total_row[key] += value

    # Adicionar linha de totais em cada tabela
    total_vcpus = (total_row['ec2_ondemand_vcpu'] + total_row['ec2_spot_vcpu'] +
                   total_row['fargate_ondemand_vcpu'] + total_row['fargate_spot_vcpu'])
    compute_table.append([
        'TOTAL',
        format_number(total_row['ec2_running_instances']),
        format_number(total_row['ec2_created_instances']),
        format_number(total_row['ec2_ondemand_vcpu']),
        format_number(total_row['ec2_spot_vcpu']),
        format_number(total_row['fargate_ondemand_vcpu']),
        format_number(total_row['fargate_spot_vcpu']),
        format_number(total_vcpus)
    ])

    container_table.append([
        'TOTAL',
        format_number(total_row['ecs_running_tasks']),
        format_number(total_row['ecs_created_tasks'])
    ])

    lambda_table.append([
        'TOTAL',
        format_number(total_row['lambda_functions']),
        format_number(total_row['lambda_invocations'])
    ])

    total_db = (total_row['rds_instances'] + total_row['documentdb_instances'] +
                total_row['neptune_instances'] + total_row['elasticache_instances'] +
                total_row['memorydb_instances'])
    database_table.append([
        'TOTAL',
        format_number(total_row['rds_instances']),
        format_number(total_row['documentdb_instances']),
        format_number(total_row['neptune_instances']),
        format_number(total_row['elasticache_instances']),
        format_number(total_row['memorydb_instances']),
        format_number(total_row['rds_connections']),
        format_number(total_db)
    ])

    total_requests = (total_row['alb_requests'] + total_row['cloudfront_requests'] +
                     total_row['apigateway_requests'])
    total_bytes = (total_row['alb_bytes'] + total_row['cloudfront_bytes'] +
                  total_row['apigateway_bytes'])
    requests_table.append([
        'TOTAL',
        format_number(total_row['alb_requests']),
        format_number(total_row['cloudfront_requests']),
        format_number(total_row['apigateway_requests']),
        format_number(total_requests),
        format_bytes(total_row['alb_bytes']),
        format_bytes(total_row['cloudfront_bytes']),
        format_bytes(total_row['apigateway_bytes']),
        format_bytes(total_bytes)
    ])

    # Imprimir tabelas
    print("\nInfrastructure metrics by profile prefix")
    print("-" * 80)

    print("\nCompute Resources:")
    print(tabulate(compute_table, headers=compute_headers, tablefmt='grid', stralign='right'))

    print("\nContainer Resources:")
    print(tabulate(container_table, headers=container_headers, tablefmt='grid', stralign='right'))

    print("\nLambda Resources:")
    print(tabulate(lambda_table, headers=lambda_headers, tablefmt='grid', stralign='right'))

    print("\nDatabase Resources:")
    print(tabulate(database_table, headers=database_headers, tablefmt='grid', stralign='right'))

    print("\nRequest Metrics (monthly average):")
    print(tabulate(requests_table, headers=requests_headers, tablefmt='grid', stralign='right'))
