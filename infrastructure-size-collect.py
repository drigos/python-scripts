import argparse
import boto3
import csv
import os
from datetime import datetime, timedelta, timezone
from read_profiles import generate_basic_info, read_profiles_from_csv

parser = argparse.ArgumentParser(description='Collect AWS infrastructure size information.')
parser.add_argument('--input-file', default='workspace/aws-profiles.csv',
                    help='Input CSV file with AWS profiles. Default: workspace/aws-profiles.csv')
parser.add_argument('--output-file', default='workspace/infrastructure-size.csv',
                    help='Output CSV file. Default: workspace/infrastructure-size.csv')

args = parser.parse_args()

input_csv_filepath = os.path.expanduser(args.input_file)
output_csv_filepath = os.path.expanduser(args.output_file)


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
    # return {
    #     'ec2_running_instances': 0,
    #     'ec2_created_instances': 0,
    #     'ec2_ondemand_vcpu': 0,
    #     'ec2_spot_vcpu': 0,
    #     'fargate_ondemand_vcpu': 0,
    #     'fargate_spot_vcpu': 0
    # }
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
    # return {
    #     'ecs_running_tasks': 0,
    #     'ecs_created_tasks': 0
    # }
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
    # return {
    #     'lambda_functions': 0,
    #     'lambda_invocations': 0
    # }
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
    # return {
    #     'rds_instances': 0,
    #     'documentdb_instances': 0,
    #     'neptune_instances': 0,
    #     'elasticache_instances': 0,
    #     'memorydb_instances': 0,
    #     'rds_connections': 0
    # }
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
    # return {
    #     'alb_requests': 0,
    #     'cloudfront_requests': 0,
    #     'apigateway_requests': 0,
    #     'alb_bytes': 0,
    #     'cloudfront_bytes': 0,
    #     'apigateway_bytes': 0
    # }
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


def collect_infrastructure_size_information():
    profiles = read_profiles_from_csv(input_csv_filepath)
    
    for profile_info in profiles:
        session = boto3.Session(profile_name=profile_info['profile_name'])
        clients = get_aws_clients(session)

        print(f"Scanning profile: {profile_info['profile_name']}")

        metrics = {
            **generate_basic_info(profile_info),
            **get_compute_metrics(clients),
            **get_container_metrics(clients),
            **get_lambda_metrics(clients),
            **get_database_metrics(clients),
            **get_request_metrics(clients)
        }

        # Salvar imediatamente após coletar cada perfil
        fieldnames = metrics.keys()
        file_exists = os.path.exists(output_csv_filepath)

        with open(output_csv_filepath, mode='a', newline='') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            if not file_exists:
                writer.writeheader()
            writer.writerow(metrics)


if __name__ == "__main__":
    # Remover arquivo existente se houver
    if os.path.exists(output_csv_filepath):
        os.remove(output_csv_filepath)
        
    collect_infrastructure_size_information()
    print(f"\nResults saved to: {output_csv_filepath}")
